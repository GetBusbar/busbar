// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

fn metric_sum(name: &str, labels: &[(&str, &str)]) -> f64 {
    crate::snapshot::snapshot()
        .expect("the actual recorder is installed")
        .iter()
        .flat_map(|family| &family.samples)
        .filter(|sample| {
            sample.name == name
                && labels.iter().all(|(key, value)| {
                    sample
                        .labels
                        .iter()
                        .any(|(held_key, held_value)| held_key == key && held_value == value)
                })
        })
        .map(|sample| {
            sample
                .value
                .parse::<f64>()
                .expect("a numeric metric sample")
        })
        .sum()
}

static TELEMETRY_PLANE: crate::plane_driver::registry::PlaneDecl =
    crate::plane_driver::registry::PlaneDecl {
        declaration: crate::plane_driver::registry::PlaneDeclaration {
            key: "telemetry-slots-data",
            fallback: true,
            config_section: "streams",
            scope_kinds: &[],
            subject_noun: "stream",
            admin_noun: "stream",
            audit_kind: "stream",
            signing_domain: None,
            signing_kid_prefix: None,
            owned_config_sections: &[],
            price_optional: &[],
            billable_classes: &[],
            class_parents: &[],
            fee_units: &[],
            metric_families: &[],
            record_kinds: &[],
            required_config_sections: &[],
            trust_keys: &[],
            served_op_classes: &[],
            record_attributes: &[],
            caller_credential_refusal: None,
            metric_labels: crate::test_hooks::metric_words::FALLBACK,
            member_paths: &[],
            member_set_paths: &[],
            words: busbar_contract::member_set::MemberSetWords::CORE,
            want_keys: &[],
        },
        wire_format_names: |_| &["telemetry-a", "telemetry-b"],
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

fn model_plane_key() -> &'static str {
    TELEMETRY_PLANE.key
}

fn shipped_protocols() -> (&'static str, &'static str) {
    let known = declared_wire_formats(model_plane_key());
    assert!(
        known.len() >= 2,
        "the actual slot metadata must declare at least two dialects; got {known:?}"
    );
    (known[0], known[1])
}

fn lane_protocol() -> &'static str {
    shipped_protocols().0
}

#[test]
fn test_bank_multithread_adds_sum_exactly_under_concurrent_scrape() {
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let slot = counter_slot(
        crate::snapshot::REQUESTS_TOTAL,
        &[
            ("ingress_protocol", "acme"),
            ("pool", "tel-bank-mt-pool"),
            ("outcome", "ok"),
        ],
    );
    assert!(slot.is_valid(), "slot table must not be full in tests");
    let before = metric_sum(
        crate::snapshot::REQUESTS_TOTAL,
        &[("pool", "tel-bank-mt-pool")],
    );

    let writers: Vec<_> = (0..8)
        .map(|_| {
            std::thread::spawn(move || {
                for _ in 0..10_000 {
                    slot.incr();
                }
            })
        })
        .collect();

    for _ in 0..50 {
        let _ = crate::snapshot::snapshot();
    }
    for w in writers {
        w.join().unwrap();
    }

    let after = metric_sum(
        crate::snapshot::REQUESTS_TOTAL,
        &[("pool", "tel-bank-mt-pool")],
    );
    assert_eq!(
        (after - before).round() as u64,
        80_000,
        "8 threads x 10k adds must sum exactly across concurrent flushes"
    );
}

#[test]
fn test_reregistration_same_labels_resolves_same_slot() {
    let labels = [("pool", "tel-rereg-pool"), ("reason", "hard_down")];
    let a = counter_slot(crate::snapshot::FAILOVERS_TOTAL, &labels);
    let b = counter_slot(crate::snapshot::FAILOVERS_TOTAL, &labels);
    assert_eq!(a, b, "identical counter label sets must share a slot");

    let hlabels = [("ingress_protocol", "acme"), ("pool", "tel-rereg-pool")];
    let h1 = histogram_slot(crate::snapshot::REQUEST_DURATION_SECONDS, &hlabels);
    let h2 = histogram_slot(crate::snapshot::REQUEST_DURATION_SECONDS, &hlabels);
    assert_eq!(h1, h2, "identical histogram label sets must share a slot");

    let c = counter_slot(
        crate::snapshot::FAILOVERS_TOTAL,
        &[("pool", "tel-rereg-pool"), ("reason", "attempt_timeout")],
    );
    assert_ne!(a, c);
}

#[test]
fn test_config_reapply_accumulates_across_generations() {
    const CHILD: &str = "BUSBAR_TELEMETRY_OWNER_TEST_CONFIG_REAPPLY_ACCUMULATES_ACROSS_GENERATIONS";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::test_config_reapply_accumulates_across_generations"
        );
        let (_, name) = full.split_once("::").expect("the crate prefix");
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the owner metadata case in a fresh process");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    crate::plane_driver::registry::publish_planes(&[&TELEMETRY_PLANE]);
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let build = || {
        AppSlots::build(
            &[("tel-gen-pool", vec![0])],
            &[("tel-gen-model", 0)],
            |index| (index == 0).then_some("tel-gen-model"),
            model_plane_key(),
        )
    };
    let gen1 = build();
    let gen2 = build();

    let labels = [("pool", "tel-gen-pool"), ("outcome", "ok")];
    let before = metric_sum(crate::snapshot::REQUESTS_TOTAL, &labels);
    request_finished_in(
        &gen1,
        model_plane_key(),
        lane_protocol(),
        "tel-gen-pool",
        "ok",
        0.001,
    );
    request_finished_in(
        &gen2,
        model_plane_key(),
        lane_protocol(),
        "tel-gen-pool",
        "ok",
        0.002,
    );
    let after = metric_sum(crate::snapshot::REQUESTS_TOTAL, &labels);
    assert_eq!(
        (after - before).round() as u64,
        2,
        "both generations must land in the same series"
    );
}

#[test]
fn test_request_finished_renders_premigration_names_and_labels() {
    const CHILD: &str =
        "BUSBAR_TELEMETRY_OWNER_TEST_REQUEST_FINISHED_RENDERS_PREMIGRATION_NAMES_AND_LABELS";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::test_request_finished_renders_premigration_names_and_labels"
        );
        let (_, name) = full.split_once("::").expect("the crate prefix");
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the owner metadata case in a fresh process");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    crate::plane_driver::registry::publish_planes(&[&TELEMETRY_PLANE]);
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let app = AppSlots::build(
        &[("tel-parity-pool", vec![0])],
        &[("tel-parity-model", 0)],
        |index| (index == 0).then_some("tel-parity-model"),
        model_plane_key(),
    );
    let ingress = shipped_protocols().1;

    request_finished_in(
        &app,
        model_plane_key(),
        ingress,
        "tel-parity-pool",
        "ok",
        0.005,
    );
    let out = crate::snapshot::snapshot().expect("the actual recorder is installed");
    let counter_line = out
        .iter()
        .flat_map(|family| &family.samples)
        .find(|sample| {
            sample.name == crate::snapshot::REQUESTS_TOTAL
                && sample
                    .labels
                    .iter()
                    .any(|(key, value)| key == "ingress_protocol" && value == ingress)
                && sample
                    .labels
                    .iter()
                    .any(|(key, value)| key == "pool" && value == "tel-parity-pool")
                && sample
                    .labels
                    .iter()
                    .any(|(key, value)| key == "outcome" && value == "ok")
        });
    assert!(
        counter_line.is_some(),
        "banked requests_total must render with the exact pre-migration labels; got:\n{out:?}"
    );
    assert!(
        !counter_line
            .unwrap()
            .labels
            .iter()
            .any(|(key, _)| key == "plane"),
        "busbar_requests_total must NOT carry a `plane` label (v1.5.4 identity); got:\n{out:?}"
    );
    assert!(
        out.iter().flat_map(|family| &family.samples).any(|sample| {
            sample
                .name
                .starts_with(crate::snapshot::REQUEST_DURATION_SECONDS)
                && sample
                    .labels
                    .iter()
                    .any(|(key, value)| key == "pool" && value == "tel-parity-pool")
                && sample.labels.iter().any(|(key, _)| key == "quantile")
        }),
        "duration summary quantile lines must render for the banked pool; got:\n{out:?}"
    );
    let count = metric_sum(
        "busbar_request_duration_seconds_count",
        &[("ingress_protocol", ingress), ("pool", "tel-parity-pool")],
    );
    assert!(
        count >= 1.0,
        "duration _count must reflect the banked sample; got {count}"
    );
}

#[test]
fn test_engine_helpers_emit_premigration_series() {
    const CHILD: &str = "BUSBAR_TELEMETRY_OWNER_TEST_ENGINE_HELPERS_EMIT_PREMIGRATION_SERIES";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::test_engine_helpers_emit_premigration_series"
        );
        let (_, name) = full.split_once("::").expect("the crate prefix");
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the owner metadata case in a fresh process");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    crate::plane_driver::registry::publish_planes(&[&TELEMETRY_PLANE]);
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let app = AppSlots::build(
        &[("tel-eng-pool", vec![0])],
        &[("tel-eng-model", 0)],
        |index| (index == 0).then_some("tel-eng-model"),
        model_plane_key(),
    );
    let pool = [("pool", "tel-eng-pool")];

    let attempts0 = metric_sum(crate::snapshot::UPSTREAM_ATTEMPTS_TOTAL, &pool);
    upstream_attempt_in(&app, "tel-eng-pool", 0, || {
        upstream_attempt_on(model_plane_key(), "tel-eng-pool", "tel-eng-model")
    });
    assert_eq!(
        (metric_sum(crate::snapshot::UPSTREAM_ATTEMPTS_TOTAL, &pool) - attempts0).round() as u64,
        1
    );

    let failures0 = metric_sum(
        crate::snapshot::UPSTREAM_FAILURES_TOTAL,
        &[
            ("pool", "tel-eng-pool"),
            ("lane", "tel-eng-model"),
            ("disposition", crate::telemetry::DISPOSITION_TRANSIENT),
        ],
    );
    upstream_failure_in(
        &app,
        "tel-eng-pool",
        0,
        crate::telemetry::DISPOSITION_TRANSIENT,
        || {
            upstream_failure_on(
                model_plane_key(),
                "tel-eng-pool",
                "tel-eng-model",
                crate::telemetry::DISPOSITION_TRANSIENT,
            )
        },
    );
    assert_eq!(
        (metric_sum(
            crate::snapshot::UPSTREAM_FAILURES_TOTAL,
            &[
                ("pool", "tel-eng-pool"),
                ("lane", "tel-eng-model"),
                ("disposition", crate::telemetry::DISPOSITION_TRANSIENT),
            ],
        ) - failures0)
            .round() as u64,
        1
    );

    let trips0 = metric_sum(crate::snapshot::BREAKER_TRIPS_TOTAL, &pool);
    breaker_trip_in(&app, "tel-eng-pool", 0, || {
        breaker_trip_on(model_plane_key(), "tel-eng-pool", "tel-eng-model")
    });
    assert_eq!(
        (metric_sum(crate::snapshot::BREAKER_TRIPS_TOTAL, &pool) - trips0).round() as u64,
        1
    );

    let fo_labels = [
        ("pool", "tel-eng-pool"),
        ("reason", busbar_kernel_egress::upstream::ERR_NET_TIMEOUT),
    ];
    let failovers0 = metric_sum(crate::snapshot::FAILOVERS_TOTAL, &fo_labels);
    failover_in(
        &app,
        "tel-eng-pool",
        busbar_kernel_egress::upstream::ERR_NET_TIMEOUT,
    );
    assert_eq!(
        (metric_sum(crate::snapshot::FAILOVERS_TOTAL, &fo_labels) - failovers0).round() as u64,
        1
    );
}

#[test]
fn test_unregistered_pool_falls_back_to_macro_emission() {
    const CHILD: &str =
        "BUSBAR_TELEMETRY_OWNER_TEST_UNREGISTERED_POOL_FALLS_BACK_TO_MACRO_EMISSION";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::test_unregistered_pool_falls_back_to_macro_emission"
        );
        let (_, name) = full.split_once("::").expect("the crate prefix");
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the owner metadata case in a fresh process");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    crate::plane_driver::registry::publish_planes(&[&TELEMETRY_PLANE]);
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let app = AppSlots::build(
        &[("tel-fb-pool", vec![0])],
        &[("tel-fb-model", 0)],
        |index| (index == 0).then_some("tel-fb-model"),
        model_plane_key(),
    );

    let labels = [("pool", "tel-fb-unregistered-pool"), ("outcome", "ok")];
    let before = metric_sum(crate::snapshot::REQUESTS_TOTAL, &labels);
    request_finished_in(
        &app,
        model_plane_key(),
        lane_protocol(),
        "tel-fb-unregistered-pool",
        "ok",
        0.001,
    );
    let after = metric_sum(crate::snapshot::REQUESTS_TOTAL, &labels);
    assert_eq!(
        (after - before).round() as u64,
        1,
        "unregistered labels must still be counted via the macro fallback"
    );
}

#[test]
fn test_histogram_bank_drains_all_thread_samples() {
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let slot = histogram_slot(
        crate::snapshot::REQUEST_DURATION_SECONDS,
        &[("ingress_protocol", "acme"), ("pool", "tel-hist-mt-pool")],
    );
    assert!(slot.is_valid());
    let labels = [("ingress_protocol", "acme"), ("pool", "tel-hist-mt-pool")];
    let before = metric_sum("busbar_request_duration_seconds_count", &labels);

    let writers: Vec<_> = (0..4)
        .map(|_| {
            std::thread::spawn(move || {
                for _ in 0..100 {
                    slot.record(0.003);
                }
            })
        })
        .collect();
    for w in writers {
        w.join().unwrap();
    }

    let after = metric_sum("busbar_request_duration_seconds_count", &labels);
    assert_eq!(
        (after - before).round() as u64,
        400,
        "every thread's buffered samples must drain at flush"
    );
}

#[test]
fn test_translation_bank_counts_known_protocol_pair() {
    const CHILD: &str = "BUSBAR_TELEMETRY_OWNER_TEST_TRANSLATION_BANK_COUNTS_KNOWN_PROTOCOL_PAIR";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::test_translation_bank_counts_known_protocol_pair"
        );
        let (_, name) = full.split_once("::").expect("the crate prefix");
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the owner metadata case in a fresh process");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    crate::plane_driver::registry::publish_planes(&[&TELEMETRY_PLANE]);
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let (from, to) = shipped_protocols();
    let labels = [("from", from), ("to", to)];
    let before = metric_sum(crate::snapshot::TRANSLATIONS_TOTAL, &labels);
    translation(from, to);
    let after = metric_sum(crate::snapshot::TRANSLATIONS_TOTAL, &labels);
    assert_eq!(
        (after - before).round() as u64,
        1,
        "known protocol pair must count via the bank"
    );

    let fb_labels = [("from", "tel-custom-proto"), ("to", to)];
    let fb_before = metric_sum(crate::snapshot::TRANSLATIONS_TOTAL, &fb_labels);
    translation("tel-custom-proto", to);
    let fb_after = metric_sum(crate::snapshot::TRANSLATIONS_TOTAL, &fb_labels);
    assert_eq!((fb_after - fb_before).round() as u64, 1);
}

/// THE CLASS INVARIANT: an observation costs BOUNDED memory whether or not anyone ever scrapes
/// `/metrics`, and the memory it does cost is RELEASED once the traffic stops.
///
/// Per-request observations must be drained into bounded aggregates even when no metrics scrape arrives. Both the bank's per-thread sample `Vec` and the exporter's per-histogram `Samples` buffer of raw `(value, timestamp)` pairs need an independent drain; retaining either raw-sample layer would let memory grow with total requests instead of reaching a plateau. The test exercises that unscripted-scrape case.
///
///
///
///
///
///
///
///
///
///
/// WHAT IT ASSERTS — the benchmark's own shape, not a ceiling. A ceiling assertion ("stayed under
/// N MiB") would pass on a build that plateaus high and never recovers, which is the reported bug.
/// So: measure a quiet BASELINE, drive a sustained burst with the maintenance drain running, then go
/// quiet and drain again, and require that the RECOVERED level lands near the baseline rather than
/// near the peak — the class-level statement of "RSS returns to idle after the load stops".
///
/// Per-THREAD jemalloc counters are used rather than process-wide ones so the measurement is immune
/// to the other tests running concurrently in this binary. That immunity has TWO holes:
///
/// 1. `telemetry::flush_to_recorder` `mem::take`s a thread's sample `Vec` and DROPS it on the
///    DRAINING thread, so a concurrent test's `render()`/`drain_pending()` frees THIS thread's
///    buffers on ITS thread and leaves `allocated - deallocated` here permanently inflated —
///    buffers on its own thread,
///    leaving this thread's `allocated -
///    deallocated` inflated. `drain_serial` keeps the
///    measured window on one drainer.
///    fresh thread per test — so even with drains serialized, an unrelated, already-finished test
///    that happened to allocate on the SAME reused thread before this one started can leave residual
///    `allocated - deallocated` bytes baked into the baseline this test reads. `drain_serial` cannot
///    close this hole: it only serializes telemetry's own drain path, not general allocator activity
///    from unrelated code. A fresh, dedicated
///    `std::thread::spawn` keeps the per-thread counters independent
///    of the reused test-harness threads.
///
/// A proof that only holds on an idle machine, or only on a freshly-started test binary, is no
/// proof, so both holes are closed explicitly. Nothing about WHAT is asserted changes — same
/// baseline, same burst, same tolerance, same failure on the pre-fix build.
///
/// Not on windows-msvc, which uses the system allocator (the jemalloc dep is target-gated; see
/// `main.rs`), so there are no jemalloc counters to read.
#[cfg(not(target_env = "msvc"))]
#[test]
fn test_observations_are_released_after_the_load_stops() {
    std::thread::Builder::new()
        .name("tel-recovery-dedicated".into())
        .spawn(measure_on_a_fresh_thread)
        .expect("spawn the dedicated measurement thread")
        .join()
        .expect("the dedicated measurement thread must not panic");
}

#[cfg(not(target_env = "msvc"))]
fn measure_on_a_fresh_thread() {
    let _drain_serial = crate::telemetry::drain_serial::lock();

    fn retained() -> u64 {
        let a = tikv_jemalloc_ctl::thread::allocatedp::read()
            .map(|m| m.get())
            .unwrap_or_default();
        let d = tikv_jemalloc_ctl::thread::deallocatedp::read()
            .map(|m| m.get())
            .unwrap_or_default();
        a.saturating_sub(d)
    }

    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let slot = histogram_slot(
        crate::snapshot::REQUEST_DURATION_SECONDS,
        &[
            ("ingress_protocol", "acme"),
            ("pool", "tel-unscraped-recovery-pool"),
        ],
    );
    assert!(slot.is_valid(), "slot table must not be full in tests");

    const BURST: usize = 2_000_000;

    const PER_INTERVAL: usize = 20_000;

    for _ in 0..PER_INTERVAL {
        slot.record(0.001);
    }
    crate::snapshot::drain_pending();

    let idle = retained();

    for i in 0..BURST {
        slot.record(0.001);
        if i % PER_INTERVAL == PER_INTERVAL - 1 {
            crate::snapshot::drain_pending();
        }
    }

    crate::snapshot::drain_pending();
    let recovered = retained().saturating_sub(idle);

    const TOLERANCE: u64 = 8 * 1024 * 1024;
    assert!(
        recovered < TOLERANCE,
        "after {BURST} observations and the traffic stopping, {recovered} bytes were still held \
         ({:.1} B/observation); a stopped load must fall back to the idle baseline, not stay parked \
         at the burst peak (tolerance {TOLERANCE} bytes)",
        recovered as f64 / BURST as f64,
    );
}

#[test]
fn test_retaining_from_truth_table() {
    use crate::snapshot::retaining_from;

    assert!(
        retaining_from(Some(true), || panic!(
            "opted_in must not be called when installed"
        )),
        "installed handle must retain"
    );

    assert!(
        !retaining_from(Some(false), || panic!(
            "opted_in must not be called after a failed install"
        )),
        "failed install must not retain"
    );

    assert!(
        retaining_from(None, || true),
        "opted-in pre-install boot window must retain"
    );
    assert!(
        !retaining_from(None, || false),
        "never configured / opted-out must not retain"
    );
}

#[test]
fn test_off_metrics_never_materializes_the_histogram_chunk() {
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let slot = histogram_slot(
        crate::snapshot::REQUEST_DURATION_SECONDS,
        &[
            ("ingress_protocol", "acme"),
            ("pool", "tel-off-no-materialize-pool"),
        ],
    );
    assert!(slot.is_valid(), "slot table must not be full in tests");

    let chunk_exists = std::thread::spawn(move || {
        for _ in 0..100_000 {
            slot.record_inner(0.001, false);
        }
        bank_internals::hist_chunk_materialized(slot)
    })
    .join()
    .unwrap();

    assert!(
        !chunk_exists,
        "record_inner(_, false) must never materialize the per-thread histogram chunk — nothing \
         will ever drain it, so allocating it at all would be pure waste"
    );
}

#[cfg(not(target_env = "msvc"))]
#[test]
fn test_off_metrics_retains_effectively_nothing_below_the_drain_threshold() {
    let _drain_serial = crate::telemetry::drain_serial::lock();

    fn retained() -> u64 {
        let a = tikv_jemalloc_ctl::thread::allocatedp::read()
            .map(|m| m.get())
            .unwrap_or_default();
        let d = tikv_jemalloc_ctl::thread::deallocatedp::read()
            .map(|m| m.get())
            .unwrap_or_default();
        a.saturating_sub(d)
    }

    let slot = histogram_slot(
        crate::snapshot::REQUEST_DURATION_SECONDS,
        &[
            ("ingress_protocol", "acme"),
            ("pool", "tel-off-retention-pool"),
        ],
    );
    assert!(slot.is_valid(), "slot table must not be full in tests");

    let warmup_slot = histogram_slot(
        crate::snapshot::REQUEST_DURATION_SECONDS,
        &[
            ("ingress_protocol", "acme"),
            ("pool", "tel-off-retention-warmup-pool"),
        ],
    );
    warmup_slot.record_inner(0.001, false);
    let idle = retained();

    const SAMPLES: usize = HIST_DRAIN_THRESHOLD - 1;
    for _ in 0..SAMPLES {
        slot.record_inner(0.001, false);
    }

    let after = retained().saturating_sub(idle);
    const TOLERANCE: u64 = 4 * 1024;
    assert!(
        after < TOLERANCE,
        "record_inner(_, false) retained {after} bytes after {SAMPLES} off-metrics samples \
         (tolerance {TOLERANCE} bytes, well under the drain-threshold backstop) — pre-fix, this \
         path buffered ~512 KiB (65,535 samples x 8 bytes) with metrics off and nothing to ever \
         drain it"
    );
}

#[test]
fn an_exited_threads_bank_is_released_and_its_counts_survive() {
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let slot = counter_slot(
        crate::snapshot::REQUESTS_TOTAL,
        &[
            ("ingress_protocol", "acme"),
            ("pool", "tel-bank-567-pool"),
            ("outcome", "ok"),
        ],
    );
    assert!(slot.is_valid(), "slot table must not be full in tests");
    let before = metric_sum(
        crate::snapshot::REQUESTS_TOTAL,
        &[("pool", "tel-bank-567-pool")],
    );
    let banks: Vec<_> = (0..6)
        .map(|_| {
            std::thread::spawn(move || {
                for _ in 0..100 {
                    slot.incr();
                }
                this_threads_bank()
            })
            .join()
            .expect("the emitting thread exits cleanly")
        })
        .collect();
    let first = metric_sum(
        crate::snapshot::REQUESTS_TOTAL,
        &[("pool", "tel-bank-567-pool")],
    );
    for bank in &banks {
        assert!(
            bank.upgrade().is_none(),
            "a bank whose thread has exited must be released by the flush, not kept"
        );
    }
    let second = metric_sum(
        crate::snapshot::REQUESTS_TOTAL,
        &[("pool", "tel-bank-567-pool")],
    );
    assert_eq!(
        (first - before).round() as u64,
        600,
        "the released banks' adds must all be exposed"
    );
    assert_eq!(
        second, first,
        "a later flush must not regress the total once the banks are gone"
    );
}

#[test]
fn off_metrics_releases_exited_banks_and_preserves_preinstall_counts() {
    const CHILD: &str = "BUSBAR_TEST_OFFLINE_BANK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let name = concat!(
            module_path!(),
            "::off_metrics_releases_exited_banks_and_preserves_preinstall_counts"
        );
        let (_, test_name) = name.split_once("::").expect("the crate prefix");
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", test_name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run this test with a fresh process recorder");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    assert!(!crate::snapshot::retaining());
    let slot = counter_slot("offline_bank_custody_total", &[]);
    let bank = std::thread::spawn(move || {
        slot.add(17);
        this_threads_bank()
    })
    .join()
    .expect("the offline emitter exits");
    assert!(
        bank.upgrade().is_none(),
        "offline telemetry has no maintenance thread to reap this bank"
    );
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    assert_eq!(metric_sum("offline_bank_custody_total", &[]), 17.0);
    slot.add(3);
    assert_eq!(metric_sum("offline_bank_custody_total", &[]), 20.0);
    assert_eq!(metric_sum("offline_bank_custody_total", &[]), 20.0);
}

#[test]
fn test_finish_outcome_mapping_503_is_exhausted() {
    const CHILD: &str = "BUSBAR_TELEMETRY_OWNER_TEST_FINISH_OUTCOME_MAPPING_503_IS_EXHAUSTED";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::test_finish_outcome_mapping_503_is_exhausted"
        );
        let (_, name) = full.split_once("::").expect("the crate prefix");
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the owner metadata case in a fresh process");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    crate::plane_driver::registry::publish_planes(&[&TELEMETRY_PLANE]);
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    model_plane_key();
    let app = AppSlots::build(
        &[("tel-f25-503-pool", vec![0])],
        &[("tel-f25-503-model", 0)],
        |index| (index == 0).then_some("tel-f25-503-model"),
        model_plane_key(),
    );
    let ingress = shipped_protocols().1;
    let exhausted = [("pool", "tel-f25-503-pool"), ("outcome", "exhausted")];
    let error = [("pool", "tel-f25-503-pool"), ("outcome", "error")];
    let exhausted0 = metric_sum(crate::snapshot::REQUESTS_TOTAL, &exhausted);
    let error0 = metric_sum(crate::snapshot::REQUESTS_TOTAL, &error);

    fallback_request_finished_in(&app, ingress, "tel-f25-503-pool", 503, 0.001);

    assert_eq!(
        (metric_sum(crate::snapshot::REQUESTS_TOTAL, &exhausted) - exhausted0).round() as u64,
        1,
        "503 maps to outcome=exhausted"
    );
    assert_eq!(
        (metric_sum(crate::snapshot::REQUESTS_TOTAL, &error) - error0).round() as u64,
        0,
        "a 503 is never counted as a plain error"
    );
    assert_eq!(outcome_of(503), "exhausted");
    assert_eq!(outcome_of(502), "error");
    assert_eq!(outcome_of(429), "client_error");
    assert_eq!(outcome_of(200), "ok");
}

#[test]
fn phase_observations_follow_callsites_and_survive_reload_without_off_metrics_buffers() {
    const CHILD: &str = "BUSBAR_TEST_REQUEST_PHASE_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::phase_observations_follow_callsites_and_survive_reload_without_off_metrics_buffers"
        );
        let (_, name) = full.split_once("::").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    crate::plane_driver::registry::publish_planes(&[&TELEMETRY_PLANE, &TELEMETRY_MOUNTED_PHASE]);
    let build = || AppSlots::build(&[("phase-pool", vec![])], &[], |_| None, model_plane_key());
    let first = build();
    let protocol = shipped_protocols().0;
    let producer = first
        .request_family(model_plane_key(), protocol, "phase-pool")
        .unwrap()
        .producer_duration[0];
    let mounted = first.mounted["telemetry-mounted-phase"][0].phase[0];
    assert!(!crate::snapshot::retaining());
    // Warm the legacy request counter bank; the new phase observation adds no allocation or
    // histogram-buffer lock/materialization while metrics are off.
    fallback_request_finished_in(&first, protocol, "phase-pool", 200, 0.001);
    assert!(!bank_internals::hist_chunk_materialized(producer));
    assert!(!bank_internals::hist_chunk_materialized(mounted));
    #[cfg(not(target_env = "msvc"))]
    let allocation = tikv_jemalloc_ctl::thread::allocatedp::read().unwrap();
    #[cfg(not(target_env = "msvc"))]
    let before_allocated = allocation.get();
    for _ in 0..1000 {
        fallback_request_finished_in(&first, protocol, "phase-pool", 200, 0.001);
    }
    #[cfg(not(target_env = "msvc"))]
    assert_eq!(allocation.get(), before_allocated);
    assert!(!bank_internals::hist_chunk_materialized(producer));

    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let generation = crate::snapshot::process_generation().unwrap();
    fallback_request_finished_in(&first, protocol, "phase-pool", 200, 0.001);
    // Legacy response-ready fallback events are not mislabeled as producer completion.
    request_finished_in(&first, model_plane_key(), protocol, "phase-pool", "ok", 0.5);
    request_finished_in(
        &first,
        "telemetry-mounted-phase",
        protocol,
        MEMBER_SET_LABEL_UNRESOLVED,
        "ok",
        0.005,
    );
    let second = build();
    fallback_request_finished_in(&second, protocol, "phase-pool", 200, 0.002);
    fallback_request_finished_in(
        &second,
        "unregistered-secret-wire",
        "secret-unregistered-pool",
        200,
        0.001,
    );
    for status in [400, 429, 500, 503] {
        fallback_request_finished_in(&second, protocol, "phase-pool", status, 0.001);
    }
    for status in [400, 429, 500, 503] {
        request_finished_in(
            &second,
            "telemetry-mounted-phase",
            protocol,
            MEMBER_SET_LABEL_UNRESOLVED,
            outcome_of(status),
            0.001,
        );
    }
    let projection = crate::snapshot::request_snapshot(32).unwrap();
    assert_eq!(projection.identities.len(), 2);
    for identity in &projection.identities {
        assert_eq!(identity.errors, 2);
        assert_eq!(identity.client_errors, 2);
    }
    let snapshot = crate::snapshot::snapshot().unwrap();
    let phase_samples: Vec<_> = snapshot
        .iter()
        .flat_map(|f| &f.samples)
        .filter(|s| s.name.starts_with("busbar_request_phase_duration_"))
        .collect();
    // The producer phase is named by the word the bound fallback plane states (D298).
    let producer_drive = crate::test_hooks::metric_words::stated(
        busbar_contract::plane::metric_labels::PRODUCER_DRIVE,
    );
    for (phase, count, sum) in [(producer_drive, 6u64, 7000u64), (RESPONSE_READY, 5, 9000)] {
        let total = |suffix: &str| -> u64 {
            phase_samples
                .iter()
                .filter(|s| {
                    s.name.ends_with(suffix)
                        && s.labels.iter().any(|(k, v)| k == "phase" && v == phase)
                })
                .map(|s| s.value.parse::<u64>().unwrap())
                .sum()
        };
        assert_eq!(total("count_total"), count);
        assert_eq!(total("sum_us_total"), sum);
        assert_eq!(total("bin_total"), count);
    }
    assert!(phase_samples.iter().all(|s| s
        .labels
        .iter()
        .all(|(_, value)| !value.contains("secret-unregistered"))));
    assert_eq!(
        metric_sum(REQUEST_PHASE_DROPPED, &[("reason", "unregistered_labels")]),
        1.0
    );
    let later = crate::snapshot::process_generation().unwrap();
    assert_eq!(generation.0, later.0);
    assert!(later.1 >= generation.1);
}

/// A mounted plane's phase observation goes into the recording thread's own bank, never under the
/// request store's process-wide state lock; the reader folds every thread's samples, so two threads
/// recording at once produce the summed histogram.
#[test]
fn mounted_phase_records_into_the_thread_bank_and_two_threads_sum() {
    const CHILD: &str = "BUSBAR_TEST_PHASE_BANK_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::mounted_phase_records_into_the_thread_bank_and_two_threads_sum"
        );
        let (_, name) = full.split_once("::").unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    const PLANE: &str = "telemetry-mounted-phase";
    crate::plane_driver::registry::publish_planes(&[&TELEMETRY_PLANE, &TELEMETRY_MOUNTED_PHASE]);
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let slots = AppSlots::build(&[("phase-set", vec![])], &[], |_| None, TELEMETRY_PLANE.key);
    let protocol = declared_wire_formats(PLANE)[0];
    let phase = slots.mounted[PLANE][0].phase[0];
    let takes = || crate::snapshot::request_store::STATE_LOCK_TAKES.with(std::cell::Cell::get);
    let record = |seconds: f64| {
        request_finished_in(
            &slots,
            PLANE,
            protocol,
            MEMBER_SET_LABEL_UNRESOLVED,
            "ok",
            seconds,
        );
    };

    let before = takes();
    for _ in 0..100 {
        record(0.001);
    }
    assert_eq!(
        takes() - before,
        0,
        "a recorded phase took the process-wide request store lock on the request thread"
    );
    assert!(bank_internals::hist_chunk_materialized(phase));

    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        for _ in 0..2 {
            scope.spawn(|| {
                start.wait();
                for _ in 0..500 {
                    record(0.002);
                }
                assert_eq!(takes(), 0, "a recording thread took the request store lock");
            });
        }
    });

    let projection = crate::snapshot::request_snapshot(32).unwrap();
    let identity = projection
        .identities
        .iter()
        .find(|identity| {
            identity.plane == PLANE
                && identity.phase == RESPONSE_READY
                && identity.ingress_protocol == protocol
        })
        .expect("the mounted phase identity is captured");
    assert_eq!(identity.count, 1100);
    assert_eq!(identity.sum_us, 100 * 1000 + 1000 * 2000);
    assert_eq!(identity.bins.iter().sum::<u64>(), 1100);
    assert_eq!(identity.errors, 0);
    assert_eq!(identity.client_errors, 0);
}

static TELEMETRY_MOUNTED_PHASE: crate::plane_driver::registry::PlaneDecl =
    crate::plane_driver::registry::PlaneDecl {
        declaration: crate::plane_driver::registry::PlaneDeclaration {
            key: "telemetry-mounted-phase",
            fallback: false,
            config_section: "streams",
            scope_kinds: &[],
            subject_noun: "stream",
            admin_noun: "stream",
            audit_kind: "stream",
            signing_domain: None,
            signing_kid_prefix: None,
            owned_config_sections: &[],
            price_optional: &[],
            billable_classes: &[],
            class_parents: &[],
            fee_units: &[],
            metric_families: &[],
            record_kinds: &[],
            required_config_sections: &[],
            trust_keys: &[],
            served_op_classes: &[],
            record_attributes: &[],
            caller_credential_refusal: None,
            // The mounted plane states the fallback words: its series carry `pool` (D287).
            metric_labels: crate::test_hooks::metric_words::FALLBACK,
            member_paths: &[],
            member_set_paths: &[],
            words: busbar_contract::member_set::MemberSetWords::CORE,
            want_keys: &[],
        },
        wire_format_names: |_| &["telemetry-a", "telemetry-b"],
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

#[test]
fn mounted_plane_request_series_are_banked_and_allocation_free() {
    const CHILD: &str = "BUSBAR_TEST_MOUNTED_PLANE_REQUEST_SERIES_BANKED_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let full = concat!(
            module_path!(),
            "::mounted_plane_request_series_are_banked_and_allocation_free"
        );
        let (_, name) = full.split_once("::").expect("the crate prefix");
        let output = std::process::Command::new(std::env::current_exe().expect("test binary"))
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, "1")
            .output()
            .expect("run the mounted-plane case in a fresh process");
        assert!(
            output.status.success(),
            "{}\n{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    }
    const MOUNTED: &str = "telemetry-mounted-phase";
    crate::plane_driver::registry::publish_planes(&[&TELEMETRY_PLANE, &TELEMETRY_MOUNTED_PHASE]);
    let app = AppSlots::build(
        &[("mounted-pool", vec![])],
        &[],
        |_| None,
        model_plane_key(),
    );
    let protocol = shipped_protocols().0;
    let finish = |outcome: &'static str, seconds: f64| {
        request_finished_in(
            &app,
            MOUNTED,
            protocol,
            MEMBER_SET_LABEL_UNRESOLVED,
            outcome,
            seconds,
        );
    };

    // Metrics off: a registered mounted-plane request lands in its banked slots, so the request
    // thread builds no cache key and no owned label (E5: 6 allocations per request before).
    assert!(!crate::snapshot::retaining());
    finish("ok", 0.001);
    #[cfg(not(target_env = "msvc"))]
    {
        let allocation = tikv_jemalloc_ctl::thread::allocatedp::read().expect("thread.allocatedp");
        let before = allocation.get();
        for _ in 0..1000 {
            finish("ok", 0.001);
        }
        assert_eq!(
            allocation.get(),
            before,
            "a registered mounted-plane request must not allocate on the request thread"
        );
    }

    // Metrics on: the banked series render with the same family, labels and counts as the
    // macro path did.
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let labels = |outcome: &'static str| {
        [
            ("plane", MOUNTED),
            ("ingress_protocol", protocol),
            ("pool", MEMBER_SET_LABEL_UNRESOLVED),
            ("outcome", outcome),
        ]
    };
    let ok0 = metric_sum(crate::snapshot::PLANE_REQUESTS_TOTAL, &labels("ok"));
    let err0 = metric_sum(crate::snapshot::PLANE_REQUESTS_TOTAL, &labels("error"));
    let duration_labels = [
        ("plane", MOUNTED),
        ("ingress_protocol", protocol),
        ("pool", MEMBER_SET_LABEL_UNRESOLVED),
    ];
    let count_name = format!("{}_count", crate::snapshot::PLANE_REQUEST_DURATION_SECONDS);
    let count0 = metric_sum(&count_name, &duration_labels);
    finish("ok", 0.004);
    finish("ok", 0.004);
    finish("error", 0.002);
    assert_eq!(
        (metric_sum(crate::snapshot::PLANE_REQUESTS_TOTAL, &labels("ok")) - ok0).round() as u64,
        2
    );
    assert_eq!(
        (metric_sum(crate::snapshot::PLANE_REQUESTS_TOTAL, &labels("error")) - err0).round() as u64,
        1
    );
    assert_eq!(
        (metric_sum(&count_name, &duration_labels) - count0).round() as u64,
        3,
        "every mounted-plane duration sample must reach the summary"
    );

    // A pool the bank did not register still counts, through the uncached fallback.
    let miss = [("plane", MOUNTED), ("pool", "mounted-unregistered-pool")];
    let miss0 = metric_sum(crate::snapshot::PLANE_REQUESTS_TOTAL, &miss);
    request_finished_in(
        &app,
        MOUNTED,
        protocol,
        "mounted-unregistered-pool",
        "ok",
        0.001,
    );
    assert_eq!(
        (metric_sum(crate::snapshot::PLANE_REQUESTS_TOTAL, &miss) - miss0).round() as u64,
        1,
        "an unbanked mounted-plane label must still be counted"
    );
}

/// OBSERVABILITY-HOT-PATH S3 (test 10): a full histogram buffer is parked for the maintenance
/// thread, not replayed into the recorder on the request thread. A third full buffer on one slot,
/// or one past the process-wide park budget, replays as before and is counted; after the tick the
/// count and sum are what was recorded either way.
///
/// The park table, its per-slot counts and the replay counter are process-wide, and any other case's
/// snapshot flushes (and so empties) the park table mid-walk: the walk runs in a fresh process of this
/// test binary that runs only this test (`own_process`), never serialised or relaxed.
#[test]
fn a_full_histogram_buffer_parks_for_the_maintenance_thread_and_overflow_is_counted() {
    const NAME: &str =
        "telemetry::tests::a_full_histogram_buffer_parks_for_the_maintenance_thread_and_overflow_is_counted";
    const OWN_PROCESS: &str = "BUSBAR_TELEMETRY_FULL_BUFFER_OWN_PROCESS";
    if std::env::var_os(OWN_PROCESS).is_some_and(|child| child == NAME) {
        full_histogram_buffer_walk();
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args(["--exact", NAME, "--test-threads=1", "--nocapture"])
        .env(OWN_PROCESS, NAME)
        .output()
        .expect("run this test in its own process");
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed"),
        "{NAME} in its own process: {}\n{stdout}\n{stderr}",
        out.status
    );
}

fn full_histogram_buffer_walk() {
    const REPLAYS: &str = "busbar_telemetry_overflow_replays_total";
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    // The maintenance thread drains (and so empties the park table) every second, and this walk
    // takes about that long: a tick between two fills frees park room, so the buffer that must
    // replay parks instead (dev loop 41210: replayed 0 where one buffer was due). Hold the drain
    // serial lock for the whole walk so only this thread's snapshots flush; the maintenance
    // thread's `drain_pending` waits on it. Recording takes no part of that lock, and the lock is
    // re-entrant on this thread, so every park, replay and snapshot below runs as in production.
    let _no_maintenance_tick = crate::telemetry::drain_serial::lock();
    let slot_for = |pool: &str| {
        let slot = histogram_slot(
            crate::snapshot::REQUEST_DURATION_SECONDS,
            &[("ingress_protocol", "acme"), ("pool", pool)],
        );
        assert!(slot.is_valid(), "slot table must not be full in tests");
        slot
    };
    let count_of = |pool: &str| {
        metric_sum(
            "busbar_request_duration_seconds_count",
            &[("ingress_protocol", "acme"), ("pool", pool)],
        )
        .round() as u64
    };
    let sum_of = |pool: &str| {
        metric_sum(
            "busbar_request_duration_seconds_sum",
            &[("ingress_protocol", "acme"), ("pool", pool)],
        )
    };
    let fill = |slots: Vec<HistogramSlot>, buffers: usize| {
        std::thread::spawn(move || {
            for slot in slots {
                for _ in 0..buffers * HIST_DRAIN_THRESHOLD {
                    slot.record(0.5);
                }
            }
            bank_internals::REQUEST_THREAD_RECORDS.with(std::cell::Cell::get)
        })
        .join()
        .expect("the recording thread exits cleanly")
    };
    let buffer = HIST_DRAIN_THRESHOLD as u64;

    // One full buffer: parked, so the request thread makes no recorder call.
    let one = slot_for("tel-park-one-pool");
    let replays0 = metric_sum(REPLAYS, &[]).round() as u64;
    assert_eq!(
        fill(vec![one], 1),
        0,
        "a full buffer must park for the maintenance thread, not replay on the request thread"
    );
    assert_eq!(count_of("tel-park-one-pool"), buffer);
    assert!((sum_of("tel-park-one-pool") - 0.5 * buffer as f64).abs() < 1e-6);

    // A third full buffer on one slot: two park, the third replays and is counted.
    let three = slot_for("tel-park-three-pool");
    assert_eq!(fill(vec![three], 3), buffer);
    let replays1 = metric_sum(REPLAYS, &[]).round() as u64;
    assert_eq!(replays1 - replays0, 1, "the one replay must be counted");
    assert_eq!(count_of("tel-park-three-pool"), 3 * buffer);
    assert!((sum_of("tel-park-three-pool") - 1.5 * buffer as f64).abs() < 1e-6);

    // The 8 MiB budget holds 16 parked buffers: 8 slots x 2 park, the 17th buffer replays.
    let pools: Vec<String> = (0..9)
        .map(|i| format!("tel-park-budget-{i}-pool"))
        .collect();
    let slots: Vec<_> = pools.iter().map(|p| slot_for(p)).collect();
    let (full, last) = slots.split_at(8);
    let mut all = full.to_vec();
    all.push(last[0]);
    let replayed = std::thread::spawn(move || {
        for slot in &all[..8] {
            for _ in 0..2 * HIST_DRAIN_THRESHOLD {
                slot.record(0.25);
            }
        }
        for _ in 0..HIST_DRAIN_THRESHOLD {
            all[8].record(0.25);
        }
        bank_internals::REQUEST_THREAD_RECORDS.with(std::cell::Cell::get)
    })
    .join()
    .expect("the recording thread exits cleanly");
    assert_eq!(replayed, buffer, "only the buffer past the budget replays");
    let replays2 = metric_sum(REPLAYS, &[]).round() as u64;
    assert_eq!(replays2 - replays1, 1, "the budget replay must be counted");
    for (i, pool) in pools.iter().enumerate() {
        let want = if i < 8 { 2 * buffer } else { buffer };
        assert_eq!(
            count_of(pool),
            want,
            "{pool}: every sample reaches the recorder"
        );
    }
}

fn lane_hist_labels(model: &str) -> Vec<Vec<(&'static str, String)>> {
    registry()
        .hists
        .descs
        .read()
        .unwrap()
        .iter()
        .filter(|d| {
            d.name == crate::snapshot::LANE_REQUEST_DURATION_SECONDS
                && d.labels.iter().any(|(k, v)| *k == "model" && v == model)
        })
        .map(|d| d.labels.clone())
        .collect()
}

fn lane_slots(
    pool: &'static str,
    lanes: &[(usize, &'static str, &'static str)],
    cap: usize,
) -> AppSlots {
    let mut slots = AppSlots::default();
    let mut per_lane = HashMap::default();
    for (idx, _, _) in lanes {
        per_lane.insert(
            *idx,
            LaneFamily {
                attempts: CounterSlot::INVALID,
                failures: [CounterSlot::INVALID; DISPOSITIONS.len()],
                trips: CounterSlot::INVALID,
            },
        );
    }
    slots.lane.insert(Box::from(pool), per_lane);
    let find = |idx: usize| lanes.iter().find(|l| l.0 == idx);
    slots.attach_lane_durations(
        |idx| find(idx).map(|l| l.1),
        |idx| find(idx).map(|l| l.2),
        cap,
    );
    slots
}

#[test]
fn lane_histogram_labels() {
    crate::plane_driver::registry::publish_planes(&[&TELEMETRY_PLANE, &LANE_LH]);
    let slots = lane_slots(
        "lh-pool",
        &[(0, "lh-inst\u{1f}lh-model", "lh-target")],
        1024,
    );
    assert!(slots.lane_duration[0].is_valid());
    let held = lane_hist_labels("lh-model");
    assert_eq!(
        held,
        vec![vec![
            ("pool", "lh-pool".to_string()),
            ("target", "lh-target".to_string()),
            ("model", "lh-model".to_string()),
            ("instance", "lh-inst".to_string()),
        ]]
    );
}

#[test]
fn lane_labels_attached_at_render() {
    crate::plane_driver::registry::publish_planes(&[&TELEMETRY_PLANE, &LANE_LR]);
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let slots = lane_slots(
        "lr-pool",
        &[(0, "lr-inst\u{1f}lr-model", "lr-target")],
        1024,
    );
    let labels = [("pool", "lr-pool"), ("instance", "lr-inst")];
    let count = format!("{}_count", crate::snapshot::LANE_REQUEST_DURATION_SECONDS);
    let before = metric_sum(&count, &labels);
    // The record path is the slot alone: a lane id, no label.
    slots.lane_duration[0].record_inner(0.25, true);
    slots.lane_duration[0].record_inner(0.5, true);
    assert_eq!((metric_sum(&count, &labels) - before).round() as u64, 2);
}

#[test]
fn lane_series_bounded() {
    crate::plane_driver::registry::publish_planes(&[&TELEMETRY_PLANE, &LANE_LB]);
    let dropped = lane_series_dropped();
    let slots = lane_slots(
        "lb-pool",
        &[
            (0, "lb-inst\u{1f}lb-a", "lb-ta"),
            (1, "lb-inst\u{1f}lb-b", "lb-tb"),
            (2, "lb-inst\u{1f}lb-c", "lb-tc"),
        ],
        1,
    );
    assert_eq!(lane_hist_labels("lb-a").len(), 1);
    assert!(
        lane_hist_labels("lb-b").is_empty(),
        "past the bound: no own series"
    );
    assert!(lane_hist_labels("lb-c").is_empty());
    assert_eq!(lane_series_dropped() - dropped, 2, "the fold is counted");
    assert_eq!(
        slots.lane_duration[1], slots.lane_duration[2],
        "both fold to one series"
    );
    assert!(lane_hist_labels("other")
        .iter()
        .any(|labels| labels.iter().any(|(k, v)| *k == "target" && v == "other")));
}

#[test]
fn refusal_counter_per_reason() {
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let stalled = [("reason", "stalled"), ("instance", "ref-inst")];
    let late = [("reason", "deadline_exceeded"), ("instance", "ref-inst")];
    let (s0, d0) = (
        metric_sum(crate::snapshot::UNIT_REFUSALS_TOTAL, &stalled),
        metric_sum(crate::snapshot::UNIT_REFUSALS_TOTAL, &late),
    );
    unit_refusal_on("ref-inst", "stalled");
    unit_refusal_on("ref-inst", "stalled");
    unit_refusal_on("ref-inst", "deadline_exceeded");
    assert_eq!(
        (metric_sum(crate::snapshot::UNIT_REFUSALS_TOTAL, &stalled) - s0).round() as u64,
        2
    );
    assert_eq!(
        (metric_sum(crate::snapshot::UNIT_REFUSALS_TOTAL, &late) - d0).round() as u64,
        1
    );
}

#[test]
fn telemetry_without_export() {
    use std::time::Duration;
    // On by default: no export instance still means a registry.
    let defaults = crate::config::TelemetryCfg::default();
    assert!(defaults.enabled);
    assert_eq!(defaults.retention_seconds, 300);
    assert_eq!(defaults.max_lane_series, 1024);
    assert_eq!(
        crate::snapshot::retention_for(true, 300, None),
        Some(Duration::from_secs(300))
    );
    // An export recorder only raises the retention.
    assert_eq!(
        crate::snapshot::retention_for(true, 300, Some(Duration::from_secs(900))),
        Some(Duration::from_secs(900))
    );
    assert_eq!(
        crate::snapshot::retention_for(true, 300, Some(Duration::from_secs(60))),
        Some(Duration::from_secs(300))
    );
}

#[test]
fn telemetry_explicit_off_503_reason() {
    use std::time::Duration;
    let off: crate::config::TelemetryCfg =
        busbar_contract::yaml::from_str("enabled: false\n").expect("parses");
    assert!(!off.enabled);
    assert_eq!(
        off.retention_seconds, 300,
        "other fields keep their defaults"
    );
    assert_eq!(crate::snapshot::retention_for(false, 300, None), None);
    assert_eq!(
        crate::snapshot::retention_for(false, 300, Some(Duration::from_secs(60))),
        Some(Duration::from_secs(60)),
        "an export recorder is its own ask"
    );
    // The 503 reason word explicit-off answers on the live `/metrics` is the admin's
    // (`ScrapeRefusal::TelemetryDisabled` -> `Cond::TelemetryDisabled`), pinned by
    // busbar-core-admin `metrics_explicit_off_is_503_with_reason_telemetry_disabled`.
    assert!(busbar_contract::yaml::from_str::<crate::config::TelemetryCfg>("bogus: 1\n").is_err());
}

macro_rules! words_plane {
    ($name:ident, $key:expr, $fallback:expr, $labels:expr) => {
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
                    billable_classes: &[],
                    class_parents: &[],
                    fee_units: &[],
                    metric_families: &[],
                    record_kinds: &[],
                    required_config_sections: &[],
                    trust_keys: &[],
                    served_op_classes: &[],
                    record_attributes: &[],
                    caller_credential_refusal: None,
                    metric_labels: $labels,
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

words_plane!(
    WORDS_FIRST,
    "words-first",
    true,
    &[
        (
            busbar_contract::plane::metric_labels::MEMBER_SET_LABEL,
            "pool"
        ),
        (busbar_contract::plane::metric_labels::MEMBER_LABEL, "model"),
    ]
);
words_plane!(
    WORDS_SECOND,
    "words-second",
    false,
    &[
        (
            busbar_contract::plane::metric_labels::MEMBER_SET_LABEL,
            "convoy"
        ),
        (busbar_contract::plane::metric_labels::MEMBER_LABEL, "truck"),
    ]
);
words_plane!(WORDS_BARE, "words-bare", false, &[]);

// The planes that serve the lane tests' lanes (each lane member names its instance): a lane's member
// set and member labels are the words its serving plane states (D287), here the fallback words.
words_plane!(
    LANE_LH,
    "lh-inst",
    false,
    crate::test_hooks::metric_words::FALLBACK
);
words_plane!(
    LANE_LR,
    "lr-inst",
    false,
    crate::test_hooks::metric_words::FALLBACK
);
words_plane!(
    LANE_LB,
    "lb-inst",
    false,
    crate::test_hooks::metric_words::FALLBACK
);

/// Every sample of `name` that carries `(key, value)`, as its label keys.
fn label_keys_of(name: &str, key: &str, value: &str) -> Vec<Vec<String>> {
    crate::snapshot::snapshot()
        .expect("the actual recorder is installed")
        .iter()
        .flat_map(|family| &family.samples)
        .filter(|sample| {
            sample.name == name
                && sample
                    .labels
                    .iter()
                    .any(|(held_key, held_value)| held_key == key && held_value == value)
        })
        .map(|sample| {
            sample
                .labels
                .iter()
                .map(|(held_key, _)| held_key.clone())
                .collect()
        })
        .collect()
}

#[test]
fn each_plane_labels_its_own_series_with_its_own_words() {
    crate::plane_driver::registry::publish_planes(&[&WORDS_FIRST, &WORDS_SECOND, &WORDS_BARE]);
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));

    upstream_attempt_on("words-first", "wm-first-set", "wm-first-lane");
    upstream_attempt_on("words-second", "wm-second-set", "wm-second-lane");
    upstream_attempt_on("words-bare", "wm-bare-set", "wm-bare-lane");
    member_set_queued_on("words-first", "wm-first-set", 3);
    member_set_queued_on("words-second", "wm-second-set", 4);
    member_set_queued_on("words-bare", "wm-bare-set", 5);

    let attempts = crate::snapshot::UPSTREAM_ATTEMPTS_TOTAL;
    let queued = crate::snapshot::MEMBER_SET_QUEUED;
    let first = label_keys_of(attempts, "pool", "wm-first-set");
    let second = label_keys_of(attempts, "convoy", "wm-second-set");
    assert_eq!(first.len(), 1, "the first plane's attempt is under `pool`");
    assert_eq!(
        second.len(),
        1,
        "the second plane's attempt is under `convoy`"
    );
    assert!(
        label_keys_of(attempts, "pool", "wm-second-set").is_empty()
            && label_keys_of(attempts, "convoy", "wm-first-set").is_empty(),
        "no plane's series carries another plane's label key"
    );
    assert_eq!(
        label_keys_of(attempts, "lane", "wm-bare-lane"),
        vec![vec!["lane".to_owned()]],
        "a plane that states no word emits no member set label"
    );
    assert_eq!(label_keys_of(queued, "pool", "wm-first-set").len(), 1);
    assert_eq!(label_keys_of(queued, "convoy", "wm-second-set").len(), 1);
    assert_eq!(
        metric_sum(queued, &[("convoy", "wm-second-set")]).round() as u64,
        4
    );
    assert_eq!(
        metric_sum(queued, &[("pool", "wm-first-set")]).round() as u64,
        3
    );
}

/// BUSBAR-9003: a slot table at its cap refuses the next label set (the caller falls back to the
/// metrics macros) and warns once, with the code, however many label sets are refused.
#[test]
fn a_full_slot_table_warns_busbar_9003_once_and_refuses_each_new_label_set() {
    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let text = |buf: &Buf| String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
    tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        let table: SlotTable<metrics::Counter> = SlotTable::new();
        assert_eq!(table.intern("pd_err2b_full", &[("k", "a")], 2), Some(0));
        assert_eq!(table.intern("pd_err2b_full", &[("k", "b")], 2), Some(1));
        assert!(
            !text(&buf).contains("diag=BUSBAR-9003"),
            "nothing is warned while the table has room"
        );
        assert_eq!(table.intern("pd_err2b_full", &[("k", "c")], 2), None);
        let first = text(&buf);
        assert!(first.contains("diag=BUSBAR-9003"), "coded: {first}");
        assert!(first.contains("pd_err2b_full"), "names the metric: {first}");
        assert_eq!(table.intern("pd_err2b_full", &[("k", "d")], 2), None);
        assert_eq!(
            text(&buf).matches("diag=BUSBAR-9003").count(),
            1,
            "warned once per table, never per registration"
        );
        assert_eq!(
            table.intern("pd_err2b_full", &[("k", "a")], 2),
            Some(0),
            "a label set already held still resolves"
        );
    });
}

/// HIST_PARK_BUDGET_BYTES is 8 MiB: the park table holds 16 full buffers of 65536 samples
/// (16 x 65536 x 8 bytes = 8 MiB exactly). Sixteen full buffers (eight slots, two each) all park
/// and none replays on the request thread; the seventeenth, on a ninth slot with none of its own
/// parked, replays there and is counted.
///
/// The park table is process-wide and any other case's snapshot empties it: like the walk above,
/// the case runs in a fresh process of this test binary that runs only it.
#[test]
fn hist_park_budget_bytes_admits_n_and_refuses_n_plus_one() {
    const NAME: &str = "telemetry::tests::hist_park_budget_bytes_admits_n_and_refuses_n_plus_one";
    const OWN_PROCESS: &str = "BUSBAR_TELEMETRY_PARK_BUDGET_OWN_PROCESS";
    if std::env::var_os(OWN_PROCESS).is_some_and(|child| child == NAME) {
        park_budget_walk();
        return;
    }
    let out = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args(["--exact", NAME, "--test-threads=1", "--nocapture"])
        .env(OWN_PROCESS, NAME)
        .output()
        .expect("run this test in its own process");
    let (stdout, stderr) = (
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    assert!(
        out.status.success() && stdout.contains("test result: ok. 1 passed; 0 failed"),
        "{NAME} in its own process: {}\n{stdout}\n{stderr}",
        out.status
    );
}

fn park_budget_walk() {
    const REPLAYS: &str = "busbar_telemetry_overflow_replays_total";
    assert_eq!(HIST_PARK_BUDGET_BYTES, 8 * 1024 * 1024);
    assert_eq!(HIST_PARK_MAX_BUFFERS, 16);
    assert_eq!(
        HIST_PARK_MAX_BUFFERS * HIST_DRAIN_THRESHOLD * std::mem::size_of::<f64>(),
        HIST_PARK_BUDGET_BYTES
    );
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    // As in the walk above: no maintenance tick may empty the park table between the fills.
    let _no_maintenance_tick = crate::telemetry::drain_serial::lock();
    let slots: Vec<HistogramSlot> = (0..9)
        .map(|i| {
            let slot = histogram_slot(
                crate::snapshot::REQUEST_DURATION_SECONDS,
                &[
                    ("ingress_protocol", "acme"),
                    ("pool", &format!("tel-park-cap-{i}-pool")),
                ],
            );
            assert!(slot.is_valid(), "slot table must not be full in tests");
            slot
        })
        .collect();
    let replays0 = metric_sum(REPLAYS, &[]).round() as u64;
    let (at_budget, past_budget) = std::thread::spawn(move || {
        for slot in &slots[..8] {
            for _ in 0..2 * HIST_DRAIN_THRESHOLD {
                slot.record(0.25);
            }
        }
        let at_budget = bank_internals::REQUEST_THREAD_RECORDS.with(std::cell::Cell::get);
        for _ in 0..HIST_DRAIN_THRESHOLD {
            slots[8].record(0.25);
        }
        let past_budget = bank_internals::REQUEST_THREAD_RECORDS.with(std::cell::Cell::get);
        (at_budget, past_budget)
    })
    .join()
    .expect("the recording thread exits cleanly");
    assert_eq!(
        at_budget, 0,
        "sixteen full buffers (8 MiB) all park: none replays on the request thread"
    );
    assert_eq!(
        past_budget, HIST_DRAIN_THRESHOLD as u64,
        "the seventeenth buffer, past the 8 MiB budget, replays on the request thread"
    );
    let replays = metric_sum(REPLAYS, &[]).round() as u64;
    assert_eq!(
        replays - replays0,
        1,
        "the one replay past the budget is counted"
    );
}

/// Full histogram buffers wait for the maintenance thread in a process-wide park of 8 MiB: exactly sixteen
/// full buffers fit it, and a seventeenth is over it (and replays on the request thread).
#[test]
fn the_histogram_park_budget_is_8_mib_so_sixteen_full_buffers_fit_and_a_seventeenth_does_not() {
    let buffer = HIST_DRAIN_THRESHOLD * std::mem::size_of::<f64>();
    assert_eq!(buffer, 524_288);
    assert_eq!(HIST_PARK_BUDGET_BYTES, 8_388_608);
    assert_eq!(HIST_PARK_MAX_BUFFERS, 16);
    assert_eq!(HIST_PARK_MAX_BUFFERS * buffer, HIST_PARK_BUDGET_BYTES);
    assert!((HIST_PARK_MAX_BUFFERS + 1) * buffer > HIST_PARK_BUDGET_BYTES);
}

#[test]
fn a_full_telemetry_slot_table_warns_busbar_9003_and_falls_back_to_the_macros() {
    #[derive(Clone, Default)]
    struct Said(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Said {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let said = Said::default();
    let writer = said.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let table: SlotTable<u8> = SlotTable::new();
    let (first, second, over, over_again) = tracing::subscriber::with_default(subscriber, || {
        tracing::callsite::rebuild_interest_cache();
        (
            table.intern("busbar_slot_table_probe", &[("series", "a")], 2),
            table.intern("busbar_slot_table_probe", &[("series", "b")], 2),
            table.intern("busbar_slot_table_probe", &[("series", "c")], 2),
            table.intern("busbar_slot_table_probe", &[("series", "d")], 2),
        )
    });
    assert_eq!(
        (first, second),
        (Some(0), Some(1)),
        "the table fills to its cap"
    );
    assert_eq!(
        over, None,
        "past the cap the caller falls back to the metrics macros"
    );
    assert_eq!(over_again, None);
    assert_eq!(
        table.intern("busbar_slot_table_probe", &[("series", "a")], 2),
        Some(0),
        "a label set already interned keeps its slot"
    );
    let text = String::from_utf8(said.0.lock().unwrap().clone()).unwrap();
    assert_eq!(
        text.matches("diag=BUSBAR-9003").count(),
        1,
        "warned once, however many label sets overflow: {text:?}"
    );
    assert!(text.contains("WARN"), "{text:?}");
    assert!(text.contains("cap=2"), "{text:?}");
}

words_plane!(
    LANE_LD,
    "ld-inst",
    false,
    crate::test_hooks::metric_words::FALLBACK
);

/// LIM-DEFAULT_TELEMETRY_RETENTION_SECONDS-enforced: a `telemetry:` block that states no
/// `retention_seconds` retains 300 s (docs/configuration.md `retention_seconds: 300   # default
/// 300`), through the retention `configure_telemetry` installs. An export recorder asking 299 s or
/// 300 s is held to the 300 s default; one asking 301 s raises it to 301 s.
#[test]
fn default_telemetry_retention_seconds_is_the_runtime_retention_when_unset() {
    use std::time::Duration;
    assert_eq!(
        crate::config::limits::DEFAULT_TELEMETRY_RETENTION_SECONDS,
        300
    );
    let unset: crate::config::TelemetryCfg =
        busbar_contract::yaml::from_str("{}").expect("an empty telemetry block parses");
    assert_eq!(unset, crate::config::TelemetryCfg::default());
    assert_eq!(unset.retention_seconds, 300);
    let retained = |export: Option<u64>| {
        crate::snapshot::retention_for(
            unset.enabled,
            unset.retention_seconds,
            export.map(Duration::from_secs),
        )
    };
    assert_eq!(retained(None), Some(Duration::from_secs(300)));
    assert_eq!(retained(Some(299)), Some(Duration::from_secs(300)));
    assert_eq!(retained(Some(300)), Some(Duration::from_secs(300)));
    assert_eq!(retained(Some(301)), Some(Duration::from_secs(301)));
}

/// LIM-DEFAULT_TELEMETRY_MAX_LANE_SERIES-enforced: with `telemetry.max_lane_series` unset, the cap
/// the lane table is built with is 1024 (docs/configuration.md `max_lane_series: 1024    # default
/// 1024`): the 1024th lane keeps its own request-duration series and the 1025th folds into
/// `target="other"`, counted once in `dropped.lane_series`.
#[test]
fn default_telemetry_max_lane_series_keeps_n_lanes_and_folds_the_next() {
    assert_eq!(
        crate::config::limits::DEFAULT_TELEMETRY_MAX_LANE_SERIES,
        1024
    );
    let unset: crate::config::TelemetryCfg =
        busbar_contract::yaml::from_str("{}").expect("an empty telemetry block parses");
    assert_eq!(unset.max_lane_series, 1024);
    // The value the lane table is built with (appbuild) when no configuration set it.
    let cap = crate::telemetry::max_lane_series();
    assert_eq!(cap, unset.max_lane_series);

    crate::plane_driver::registry::publish_planes(&[&TELEMETRY_PLANE, &LANE_LD]);
    let members: Vec<String> = (0..=cap)
        .map(|i| format!("ld-inst\u{1f}ld-m-{i}"))
        .collect();
    let mut slots = AppSlots::default();
    let mut per_lane = HashMap::default();
    for idx in 0..members.len() {
        per_lane.insert(
            idx,
            LaneFamily {
                attempts: CounterSlot::INVALID,
                failures: [CounterSlot::INVALID; DISPOSITIONS.len()],
                trips: CounterSlot::INVALID,
            },
        );
    }
    slots.lane.insert(Box::from("ld-pool"), per_lane);
    let dropped = lane_series_dropped();
    slots.attach_lane_durations(
        |idx| members.get(idx).map(String::as_str),
        |_| Some("ld-target"),
        cap,
    );

    assert_eq!(slots.lane_duration.len(), cap + 1);
    assert_eq!(lane_hist_labels("ld-m-0").len(), 1);
    assert_eq!(
        lane_hist_labels(&format!("ld-m-{}", cap - 1)).len(),
        1,
        "the 1024th lane keeps its own series"
    );
    assert!(
        lane_hist_labels(&format!("ld-m-{cap}")).is_empty(),
        "the 1025th lane has no series of its own"
    );
    assert_eq!(
        lane_series_dropped() - dropped,
        1,
        "exactly the one lane past the cap is folded"
    );
    assert_ne!(slots.lane_duration[cap - 1], slots.lane_duration[cap]);
    assert!(lane_hist_labels("other").iter().any(|labels| {
        labels.iter().any(|(k, v)| *k == "pool" && v == "ld-pool")
            && labels.iter().any(|(k, v)| *k == "target" && v == "other")
    }));
}
