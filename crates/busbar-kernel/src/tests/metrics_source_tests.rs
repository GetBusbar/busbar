// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::json::{self, JsonContainerTrait, JsonValueTrait};

#[test]
fn budgeted_projection_keeps_real_families_and_retires_its_own_credit() {
    use crate::limits::process_admission::{AdmissionClass, ProcessAdmission};
    let source = identity_source();
    metrics::with_local_recorder(&source, || {
        metrics::counter!("budgeted_counter", "pool" => "p").increment(7);
        metrics::gauge!("budgeted_gauge", "pool" => "p").set(4.0);
    });
    let process = ProcessAdmission::with_limits(0, 4 * 1024 * 1024, 0);
    let request = process.try_enter(AdmissionClass::Operator).unwrap();
    let captured = source.snapshot_budgeted(&request).unwrap().unwrap();
    assert!(process.used().0 > 0);
    assert_eq!(
        ordered_families(captured.value()),
        ordered_families(&source.snapshot().unwrap())
    );
    let used = process.used();
    let second = source.snapshot_budgeted(&request).unwrap().unwrap();
    assert!(process.used().0 > used.0);
    drop(second);
    assert_eq!(process.used(), used);
    drop(captured);
    assert_eq!(process.used(), (0, 0));
}

#[test]
fn first_denial_in_the_visited_counter_shard_is_reported_only_after_capture() {
    use crate::limits::process_admission::{AdmissionClass, ProcessAdmission};
    let source = identity_source();
    let denied = Key::from_parts(
        crate::snapshot::ADMISSION_DENIED_TOTAL,
        vec![metrics::Label::new("gate", "inbound_body_bytes")],
    );
    // Pinned metrics-util registry chooses the low hash bits with this exact shard count.
    let mask = std::thread::available_parallelism()
        .map_or(1, |n| n.get())
        .next_power_of_two()
        - 1;
    let target = (0..100_000)
        .map(|i| Key::from_name(format!("projection_probe_{i}")))
        .find(|key| (key.get_hash() as usize & mask) == (denied.get_hash() as usize & mask))
        .unwrap();
    metrics::with_local_recorder(&source, || {
        source
            .register_counter(
                &target,
                &metrics::Metadata::new("output-test", metrics::Level::INFO, None),
            )
            .increment(1);
    });
    assert!(!source.registry.get_counter_handles().contains_key(&denied));
    let process = ProcessAdmission::with_limits(0, 1, 0);
    let request = process.try_enter(AdmissionClass::Operator).unwrap();
    let (sent, received) = std::sync::mpsc::channel();
    let worker = std::thread::spawn(move || {
        metrics::with_local_recorder(&source, || {
            let error = match source.snapshot_budgeted(&request) {
                Err(error) => error,
                Ok(_) => panic!("one byte cannot fund the retained handle vector"),
            };
            assert_eq!(error, OutputError::Capacity);
            assert_eq!(process.used(), (0, 0));
            assert!(!source.registry.get_counter_handles().contains_key(&denied));
            error.report();
            let counter = source
                .registry
                .get_counter_handles()
                .remove(&denied)
                .unwrap();
            assert_eq!(counter.get_inner().load(Ordering::Relaxed), 1);
            sent.send(()).unwrap();
        });
    });
    received
        .recv_timeout(Duration::from_secs(5))
        .expect("projection must not re-enter a held registry shard");
    worker.join().unwrap();
}

#[cfg(not(target_env = "msvc"))]
#[test]
fn real_family_builder_allocation_traffic_fits_reserved_projection_credit() {
    use crate::limits::process_admission::{AdmissionClass, ProcessAdmission};
    let process = ProcessAdmission::with_limits(0, 1024 * 1024, 0);
    let request = process.try_enter(AdmissionClass::Operator).unwrap();
    let key = Key::from_parts(
        "allocation_probe",
        vec![metrics::Label::new("pool", "long-label".repeat(100))],
    );
    let mut scope = CaptureScope::new(&request).unwrap();
    let mut building = Building::new();
    crate::ThreadAllocated::reset();
    output::series(&mut scope, &key, 9).unwrap();
    put(
        &mut building,
        SCRAPE_KIND_SUMMARY,
        &key,
        (0..9)
            .map(|i| ("_count", Some(i.to_string()), f64::MAX.to_string()))
            .collect(),
    );
    let allocated = crate::ThreadAllocated::bytes();
    assert!(allocated > 0);
    assert!(
        allocated <= u64::try_from(process.used().0).unwrap(),
        "{allocated} bytes exceeded the pre-reserved requested-storage bound"
    );
    drop(building);
    drop(scope);
    assert_eq!(process.used(), (0, 0));
}

fn ordered_families(families: &[Family]) -> Vec<Family> {
    let mut ordered = families.to_vec();
    ordered.sort_by(|a, b| a.kind.cmp(&b.kind).then_with(|| a.name.cmp(&b.name)));
    for family in &mut ordered {
        let mut series: std::collections::BTreeMap<Vec<(String, String)>, Vec<_>> =
            std::collections::BTreeMap::new();
        for sample in std::mem::take(&mut family.samples) {
            let key = sample
                .labels
                .iter()
                .filter(|(k, _)| k != "le" && k != "quantile")
                .cloned()
                .collect();
            series.entry(key).or_default().push(sample);
        }
        family.samples = series.into_values().flatten().collect();
    }
    ordered
}

fn workload() {
    let recording: Vec<json::Value> =
        json::parse_str(busbar_contract::test_support::metrics::RECORDING)
            .expect("the kind's neutral recording");
    for record in recording {
        let name = record["name"].as_str().unwrap().to_owned();
        let labels: Vec<(String, String)> = record["labels"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|pair| {
                (
                    pair[0].as_str().unwrap().to_owned(),
                    pair[1].as_str().unwrap().to_owned(),
                )
            })
            .collect();
        match record["op"].as_str().unwrap() {
            "describe" => {
                let help = record["help"].as_str().unwrap().to_owned();
                match record["kind"].as_str().unwrap() {
                    "counter" => metrics::describe_counter!(name, help),
                    "gauge" => metrics::describe_gauge!(name, help),
                    "histogram" => metrics::describe_histogram!(name, help),
                    other => panic!("unknown recording kind: {other}"),
                }
            }
            "counter" => {
                metrics::counter!(name, &labels).increment(record["value"].as_u64().unwrap())
            }
            "gauge" => metrics::gauge!(name, &labels).set(record["value"].as_f64().unwrap()),
            "histogram" => {
                metrics::histogram!(name, &labels).record(record["value"].as_f64().unwrap())
            }
            "register_histogram" => {
                let _registered = metrics::histogram!(name, &labels);
            }
            other => panic!("unknown recording operation: {other}"),
        }
    }
}

#[test]
fn source_preserves_the_kinds_raw_metric_vector() {
    let source: &'static Source = Box::leak(Box::new(Source::isolated(
        Duration::from_secs(20),
        std::num::NonZeroU32::new(3).unwrap(),
        Duration::from_secs(60),
    )));
    metrics::with_local_recorder(&source, workload);
    let expected: Vec<Family> = json::parse_str(busbar_contract::test_support::metrics::SNAPSHOT)
        .expect("the kind's raw snapshot vector");
    // Adopted request-recorder health is additional to the unchanged kind recording vector.
    let all = source.snapshot().unwrap();
    let actual: Vec<_> = all
        .into_iter()
        .filter(|family| !family.name.starts_with("busbar_telemetry_request_"))
        .collect();
    assert_eq!(ordered_families(&actual), ordered_families(&expected));
    assert_eq!(
        actual.len(),
        7,
        "all recorded metric families, including idle histogram"
    );
}

#[test]
fn the_window_rolls_while_count_and_sum_never_reset() {
    let (width, n) = (Duration::from_secs(10), 3);
    let t0 = Instant::now();
    let mut d = Rolling::default();
    d.add(100.0, t0, width, n);
    d.add(1.0, t0 + width * 4, width, n);
    d.add(2.0, t0 + width * 4 + Duration::from_secs(1), width, n);
    let window = d.window(t0 + width * 4 + Duration::from_secs(2), width, n);
    assert_eq!((d.count, d.sum), (3, 103.0));
    assert_eq!(window.count(), 2, "the first span is past the window");
    assert_eq!(window.quantile(1.0), Some(2.0));
    assert_eq!(d.buckets.len(), 1, "the expired span was dropped");
    d.add(5.0, t0, width, n);
    assert_eq!(
        (d.count, d.buckets.len()),
        (4, 1),
        "a sample older than every span is counted, not placed"
    );
}

#[test]
fn out_of_order_histogram_observations_fill_a_missing_live_bucket() {
    let width = Duration::from_secs(10);
    let start = Instant::now();
    let mut rolling = Rolling::default();
    for (offset, value) in [(0, 1.0), (20, 2.0), (12, 3.0), (8, 4.0)] {
        rolling.add(value, start + Duration::from_secs(offset), width, 3);
    }
    let window = rolling.window(start + Duration::from_secs(22), width, 3);
    assert_eq!(window.count(), 4);
    assert_eq!((rolling.count, rolling.sum), (4, 10.0));
}

#[test]
fn host_metrics_keep_their_family_and_component_wire_names() {
    let family = |name: &str, kind, samples: &[&str]| Family {
        name: name.into(),
        help: None,
        unit: None,
        kind,
        samples: samples
            .iter()
            .map(|&sample| Sample {
                name: sample.into(),
                labels: vec![],
                value: "1".into(),
            })
            .collect(),
    };
    let mut host = vec![
        family("requests", SCRAPE_KIND_COUNTER, &["requests"]),
        family(
            "latency",
            SCRAPE_KIND_SUMMARY,
            &["latency", "latency_sum", "latency_count", "latency_sum"],
        ),
    ];
    let plugins = vec![
        family("requests_total", SCRAPE_KIND_GAUGE, &["requests_total"]),
        family("other", SCRAPE_KIND_GAUGE, &["other"]),
        family(
            "latency_sum_total",
            SCRAPE_KIND_COUNTER,
            &["latency_sum_total"],
        ),
    ];
    append_plugin_families(&mut host, plugins, &mut None).unwrap();
    assert_eq!(
        host.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
        ["requests", "latency", "other"]
    );
}

fn identity_source() -> &'static Source {
    Box::leak(Box::new(Source::isolated(
        crate::snapshot::GAUGE_IDLE_TIMEOUT,
        crate::snapshot::SUMMARY_BUCKETS,
        crate::snapshot::GAUGE_IDLE_TIMEOUT,
    )))
}

fn identity_values(families: &[Family], sample_name: &str) -> Vec<String> {
    let mut values: Vec<_> = families
        .iter()
        .flat_map(|family| &family.samples)
        .filter(|sample| sample.name == sample_name)
        .map(|sample| sample.value.clone())
        .collect();
    values.sort();
    values
}

#[test]
fn fallback_queue_depth_returns_after_idle_eviction() {
    // The installed recorder and the fallback-plane registry are process-wide.
    const CHILD: &str = "BUSBAR_TEST_QUEUE_GAUGE_IDLE_EVICTION";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::fallback_queue_depth_returns_after_idle_eviction"
        );
        let (_, name) = full.split_once("::").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }

    crate::snapshot::init_for_test(Duration::from_secs(3600));
    assert!(crate::snapshot::recorder_installed());
    let source: &'static Source = Box::leak(Box::new(Source::isolated(
        Duration::from_secs(3600),
        crate::snapshot::SUMMARY_BUCKETS,
        Duration::ZERO,
    )));
    let plane = crate::plane_driver::dispatch::fallback_key();
    let gauge = crate::snapshot::MEMBER_SET_QUEUED;
    metrics::with_local_recorder(&source, || {
        crate::telemetry::member_set_queued_on(plane, "idle-queue", 3);
        assert_eq!(identity_values(&source.snapshot().unwrap(), gauge), ["3"]);

        // Only elapsed idle time matters; this source evicts after any positive duration.
        std::thread::sleep(Duration::from_millis(1));
        assert!(identity_values(&source.snapshot().unwrap(), gauge).is_empty());

        crate::telemetry::member_set_queued_on(plane, "idle-queue", 7);
        assert_eq!(identity_values(&source.snapshot().unwrap(), gauge), ["7"]);
    });
}

#[test]
fn raw_label_values_keep_distinct_exported_series() {
    const COUNTER: &str = "busbar_identity_counter";
    const GAUGE: &str = "busbar_identity_gauge";
    const SUMMARY: &str = "busbar_identity_summary";
    const SUMMARY_SUM: &str = "busbar_identity_summary_sum";
    const SUMMARY_COUNT: &str = "busbar_identity_summary_count";
    for (left, right) in [("\\", "\\\\"), ("\"", "\\\"")] {
        assert_ne!(left, right);
        let source = identity_source();
        let (counters, gauges, histograms) = metrics::with_local_recorder(&source, || {
            let counters =
                [left, right].map(|label| metrics::counter!(COUNTER, "identity" => label));
            let gauges = [left, right].map(|label| metrics::gauge!(GAUGE, "identity" => label));
            let histograms =
                [left, right].map(|label| metrics::histogram!(SUMMARY, "identity" => label));
            (counters, gauges, histograms)
        });
        for (at, value) in [17, 23].into_iter().enumerate() {
            counters[at].increment(value);
            gauges[at].set(value as f64);
            histograms[at].record(value as f64);
        }
        let first = source.snapshot().unwrap();
        assert_eq!(identity_values(&first, COUNTER), ["17", "23"]);
        assert_eq!(identity_values(&first, GAUGE), ["17", "23"]);
        assert_eq!(identity_values(&first, SUMMARY_SUM), ["17", "23"]);
        assert_eq!(identity_values(&first, SUMMARY_COUNT), ["1", "1"]);
        for name in [COUNTER, GAUGE, SUMMARY_SUM, SUMMARY_COUNT] {
            let mut identities: Vec<_> = first
                .iter()
                .flat_map(|family| &family.samples)
                .filter(|sample| sample.name == name)
                .map(|sample| {
                    let label = sample
                        .labels
                        .iter()
                        .find(|(key, _)| key == "identity")
                        .unwrap();
                    (label.1.clone(), sample.value.as_str())
                })
                .collect();
            identities.sort();
            let values = if name == SUMMARY_COUNT {
                ["1", "1"]
            } else {
                ["17", "23"]
            };
            let mut expected = vec![(left.to_owned(), values[0]), (right.to_owned(), values[1])];
            expected.sort();
            assert_eq!(identities, expected, "exported identity and value: {name}");
        }
        let summary = first.iter().find(|family| family.name == SUMMARY).unwrap();

        let expected_names: Vec<_> = [17, 23]
            .iter()
            .flat_map(|_| {
                std::iter::repeat_n(SUMMARY, QUANTILES.len()).chain([SUMMARY_SUM, SUMMARY_COUNT])
            })
            .collect();
        assert_eq!(
            summary
                .samples
                .iter()
                .map(|sample| sample.name.as_str())
                .collect::<Vec<_>>(),
            expected_names
        );
        let again = source.snapshot().unwrap();
        assert_eq!(identity_values(&again, COUNTER), ["17", "23"]);
        assert_eq!(identity_values(&again, SUMMARY_COUNT), ["1", "1"]);
        std::thread::scope(|threads| {
            threads.spawn(|| counters[0].increment(5));
            threads.spawn(|| counters[1].increment(7));
        });
        gauges[0].set(41.0);
        histograms[1].record(7.0);
        let updated = source.snapshot().unwrap();
        assert_eq!(identity_values(&updated, COUNTER), ["22", "30"]);
        assert_eq!(identity_values(&updated, GAUGE), ["23", "41"]);
        assert_eq!(identity_values(&updated, SUMMARY_SUM), ["17", "30"]);
        assert_eq!(identity_values(&updated, SUMMARY_COUNT), ["1", "2"]);
    }
}

#[test]
fn raw_duplicate_labels_keep_registry_identity_and_existing_display_semantics() {
    const COUNTER: &str = "busbar_identity_duplicate_labels";
    let source = identity_source();
    metrics::with_local_recorder(&source, || {
        let duplicate = vec![
            metrics::Label::new("key", "first"),
            metrics::Label::new("other", "middle"),
            metrics::Label::new("key", "last"),
        ];
        let displayed = vec![
            metrics::Label::new("key", "last"),
            metrics::Label::new("other", "middle"),
        ];
        metrics::counter!(COUNTER, duplicate.clone()).increment(5);
        metrics::counter!(COUNTER, displayed).increment(11);
        metrics::counter!(COUNTER, duplicate).increment(2);
    });
    let families = source.snapshot().unwrap();
    assert_eq!(identity_values(&families, COUNTER), ["11", "7"]);
    let family = families
        .iter()
        .find(|family| family.name == COUNTER)
        .unwrap();
    let expected = vec![
        ("key".to_string(), "last".to_string()),
        ("other".to_string(), "middle".to_string()),
    ];
    assert!(
        family
            .samples
            .iter()
            .all(|sample| sample.labels == expected),
        "first label position and last duplicate value remain the presentation"
    );
}

#[test]
fn series_order_uses_raw_labels_without_wire_encoding() {
    const COUNTER: &str = "busbar_identity_order";
    let source = identity_source();

    metrics::with_local_recorder(&source, || {
        for (label, value) in [("\n", 19), ("\"", 17), ("\\\\", 23), ("\\", 31)] {
            metrics::counter!(COUNTER, "identity" => label).increment(value);
        }
    });
    for _ in [(), ()] {
        let families = source.snapshot().unwrap();
        let family = families
            .iter()
            .find(|family| family.name == COUNTER)
            .unwrap();
        let values: Vec<_> = family
            .samples
            .iter()
            .map(|sample| sample.value.as_str())
            .collect();
        assert_eq!(values, ["19", "17", "31", "23"]);
    }
}

#[test]
fn snapshot_keeps_series_ordered_at_insert_and_never_sorts() {
    let source = include_str!("../snapshot/source.rs");
    let start = source.find("pub fn snapshot(&self)").expect("snapshot fn");
    let end = source[start..]
        .find("/// Select at most 32")
        .expect("end of snapshot fn");
    let body = &source[start..start + end];
    assert!(
        !body.contains(".sort"),
        "snapshot() runs on the scrape path and must not sort; order series at insert"
    );
}

#[test]
fn families_come_out_by_kind_then_name_and_series_by_labels() {
    const PREFIX: &str = "busbar_order_probe_";
    let source = identity_source();

    metrics::with_local_recorder(&source, || {
        metrics::counter!("busbar_order_probe_b_total", "k" => "z").increment(1);
        metrics::counter!("busbar_order_probe_b_total", "k" => "a").increment(2);
        metrics::counter!("busbar_order_probe_a_total").increment(3);
        metrics::gauge!("busbar_order_probe_0_gauge").set(4.0);
        metrics::histogram!("busbar_order_probe_a_seconds").record(5.0);
    });
    for _ in [(), ()] {
        let families = source.snapshot().unwrap();
        let ours: Vec<_> = families
            .iter()
            .filter(|family| family.name.starts_with(PREFIX))
            .collect();
        assert_eq!(
            ours.iter()
                .map(|family| (family.kind, family.name.as_str()))
                .collect::<Vec<_>>(),
            [
                (SCRAPE_KIND_COUNTER, "busbar_order_probe_a_total"),
                (SCRAPE_KIND_COUNTER, "busbar_order_probe_b_total"),
                (SCRAPE_KIND_GAUGE, "busbar_order_probe_0_gauge"),
                (SCRAPE_KIND_SUMMARY, "busbar_order_probe_a_seconds"),
            ],
            "the engine's families come out by kind, then by name"
        );
        assert_eq!(
            ours[1]
                .samples
                .iter()
                .map(|sample| (sample.labels.clone(), sample.value.as_str()))
                .collect::<Vec<_>>(),
            [
                (vec![("k".to_string(), "a".to_string())], "2"),
                (vec![("k".to_string(), "z".to_string())], "1"),
            ],
            "series come out by their labels with names, labels and values unchanged"
        );
        let summary: Vec<_> = ours[3]
            .samples
            .iter()
            .map(|sample| {
                let quantile = sample
                    .labels
                    .iter()
                    .find(|(key, _)| key == QUANTILE_LABEL)
                    .map(|(_, value)| value.as_str());
                (sample.name.as_str(), quantile)
            })
            .collect();
        let name = "busbar_order_probe_a_seconds";
        assert_eq!(
            summary,
            [
                (name, Some("0")),
                (name, Some("0.5")),
                (name, Some("0.9")),
                (name, Some("0.95")),
                (name, Some("0.99")),
                (name, Some("0.999")),
                (name, Some("1")),
                ("busbar_order_probe_a_seconds_sum", None),
                ("busbar_order_probe_a_seconds_count", None),
            ],
            "a summary's lines stay together: quantiles ascending, then _sum, then _count"
        );
    }
}
