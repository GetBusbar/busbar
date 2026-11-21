// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::config::{ExportCfg, ExportDefs};

#[test]
fn a_busy_request_capture_refuses_the_whole_granted_scrape_and_recovers() {
    let _serial = crate::telemetry::drain_serial::lock();
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let captured = crate::snapshot::request_store::with_workspace_held(|| {
        futures::executor::block_on(lend(None, || read(SNAPSHOT_SCOPE_WHOLE)))
    });
    assert_eq!(captured, Snapshot::NotReady);
    let recovered = futures::executor::block_on(lend(None, || read(SNAPSHOT_SCOPE_WHOLE)));
    assert!(matches!(recovered, Snapshot::Families(_)));
}

#[test]
fn an_explicit_neutral_declaration_selects_the_recorder_consumer() {
    let defs: ExportDefs = busbar_contract::yaml::from_str(
        "metrics: { module: arbitrary-sink, settings: { vendor_option: opaque } }\n",
    )
    .expect("parses");
    let mut errors = Vec::new();
    let mut cfg = ExportCfg::default();
    for (name, def) in defs {
        let projection = crate::export::projection::resolve_projection(
            &name,
            &def.module,
            Some(&[busbar_contract::export_stream::ExportStream::Metrics]),
            def.streams.as_deref(),
            def.fields.as_deref(),
            def.durable,
            &mut errors,
        );
        let (scrape, recorder) = super::super::plugin::scrape_instance(
            projection,
            Some(&[busbar_contract::export_stream::ExportStream::Metrics]),
            Some(busbar_contract::export_calls::RecorderRequirements {
                retention_seconds: 60,
                key_gauge_limit: 7,
            }),
            cfg.plugins.iter().any(|plugin| plugin.scrape),
        )
        .expect("explicit declaration admits");
        if scrape {
            cfg.recorder = recorder;
        }
        cfg.plugins.push(crate::config::PluginExportSettings {
            name,
            def,
            projection,
            scrape,
        });
    }
    assert!(errors.is_empty(), "{errors:?}");
    let scraped: Vec<_> = cfg
        .plugins
        .iter()
        .filter(|p| p.scrape)
        .map(|p| &p.name)
        .collect();
    assert_eq!(scraped, ["metrics"]);
    assert_eq!(
        cfg.recorder
            .as_ref()
            .map(|r| (r.retention_seconds, r.key_gauge_limit)),
        Some((60, 7)),
        "the recorder's settings ride on the scrape sink's instance"
    );
}

#[test]
fn no_scrape_instance_declares_no_route() {
    assert!(crate::export::route_decls(&ExportCfg::default()).is_empty());
}

#[tokio::test]
async fn an_ungranted_crossing_reads_no_snapshot() {
    assert_eq!(read(0).await, Snapshot::Refused(NOT_GRANTED));
    assert_eq!(
        read(SNAPSHOT_SCOPE_HOOKS).await,
        Snapshot::Refused(NOT_GRANTED)
    );
}

#[tokio::test]
async fn the_snapshot_lend_is_captured_inside_the_crossing() {
    crate::snapshot::init_for_test(std::time::Duration::from_secs(3600));
    let outside = read(SNAPSHOT_SCOPE_HOOKS);
    let (whole, hooks, unknown) = lend(None, || {
        (
            read(SNAPSHOT_SCOPE_WHOLE),
            read(SNAPSHOT_SCOPE_HOOKS),
            read(7),
        )
    });
    assert!(matches!(whole.await, Snapshot::Families(_)));
    assert_eq!(hooks.await, Snapshot::Families(Vec::new()));
    assert_eq!(unknown.await, Snapshot::Refused(UNKNOWN_SCOPE));
    assert_eq!(outside.await, Snapshot::Refused(NOT_GRANTED));
    assert_eq!(read(0).await, Snapshot::Refused(NOT_GRANTED));
}

#[tokio::test]
async fn nested_and_panicking_crossings_restore_the_prior_lend() {
    let (unknown, hooks) = lend(None, || {
        let panic = std::panic::catch_unwind(|| {
            lend(None, || panic!("a crossing unwinds"));
        });
        assert!(panic.is_err());
        (read(7), read(SNAPSHOT_SCOPE_HOOKS))
    });
    assert_eq!(unknown.await, Snapshot::Refused(UNKNOWN_SCOPE));
    assert_eq!(hooks.await, Snapshot::Families(Vec::new()));
    assert_eq!(read(0).await, Snapshot::Refused(NOT_GRANTED));
}

#[test]
fn recorder_admission_needs_a_declaration_and_rejects_competing_or_invalid_requests() {
    use busbar_contract::export_calls::RecorderRequirements;
    use busbar_contract::export_stream::ExportStream;
    let declared = [ExportStream::Metrics];
    let mut errors = Vec::new();
    let projection = crate::export::projection::resolve_projection(
        "neutral",
        "any-module",
        Some(&declared),
        None,
        None,
        false,
        &mut errors,
    );
    assert!(errors.is_empty());
    let admit = |recorder, already| {
        super::super::plugin::scrape_instance(projection, Some(&declared), recorder, already)
    };
    assert_eq!(admit(None, false).unwrap(), (false, None));
    let valid = RecorderRequirements {
        retention_seconds: 60,
        key_gauge_limit: 7,
    };
    assert_eq!(admit(Some(valid), false).unwrap(), (true, Some(valid)));
    assert!(admit(Some(valid), true).is_err());
    assert!(admit(
        Some(RecorderRequirements {
            retention_seconds: 0,
            ..valid
        }),
        false
    )
    .is_err());
    assert!(super::super::plugin::scrape_instance(projection, None, Some(valid), false).is_err());
    let excluded = crate::export::projection::resolve_projection(
        "neutral",
        "any-module",
        Some(&declared),
        Some(&[]),
        None,
        false,
        &mut errors,
    );
    assert_eq!(
        super::super::plugin::scrape_instance(excluded, Some(&declared), Some(valid), false)
            .unwrap(),
        (false, None)
    );
}

/// HOOK-NATIVE-STATUS (#456, DES-NATIVE-HOOKS-PARITY §B.2(9)): `/metrics/hooks` serves what the generation's
/// native hooks reported through their declared METRIC records, from the process recorder's hooks scope; a
/// hook the generation does not configure (removed by a reload) is not served, and no other kind is. A
/// summary is served as `_sum`/`_count` counters and `_min`/`_max` gauges.
#[test]
fn hook_families_serve_what_the_generations_native_hooks_reported() {
    use busbar_contract::export_calls::codes::{SCRAPE_KIND_COUNTER, SCRAPE_KIND_GAUGE};
    use busbar_plugin_abi::records::metric::{MX_ADD, MX_COUNTER, MX_OBSERVE, MX_SUMMARY};
    use busbar_plugin_abi::types::KindCode;
    use busbar_ports::metric::{MetricDecl, MetricSinks};
    let decls = [
        MetricDecl {
            id: 1,
            kind: MX_COUNTER,
            name: "hns_ranked_total",
            label_keys: &["tier"],
        },
        MetricDecl {
            id: 2,
            kind: MX_SUMMARY,
            name: "hns_score",
            label_keys: &[],
        },
    ];
    let sinks = crate::recorder::ProcessSinks;
    let live = sinks
        .sink(KindCode::Hook, "hns-ranker", &decls)
        .expect("declares")
        .expect("a hook that declares metrics gets a sink");
    live.observe(1, MX_ADD, 2.0, &["gold"]);
    live.observe(2, MX_OBSERVE, 3.0, &[]);
    live.observe(2, MX_OBSERVE, 5.0, &[]);
    let gone = sinks
        .sink(KindCode::Hook, "hns-removed", &decls)
        .expect("declares")
        .expect("sink");
    gone.observe(1, MX_ADD, 7.0, &["gold"]);
    let store = sinks
        .sink(KindCode::Store, "hns-ranker", &decls)
        .expect("declares")
        .expect("sink");
    store.observe(1, MX_ADD, 9.0, &["gold"]);
    assert!(
        sinks
            .sink(KindCode::Hook, "hns-quiet", &[])
            .expect("nothing to declare")
            .is_none(),
        "a hook that declares no metric gets no sink"
    );

    let base = crate::inbound::native::tests::app();
    let mut app = (*base).clone();
    app.hook_registry.insert(
        "hns-ranker".to_owned(),
        serde_json::from_value(serde_json::json!({"kind": "gate", "module": "test-hook"}))
            .expect("hook"),
    );
    let families = hook_families(&app);
    let family = |name: &str| {
        families
            .iter()
            .find(|f| f.name == name)
            .unwrap_or_else(|| panic!("{name} served: {families:?}"))
    };
    let ranked = family("hns_ranked_total");
    assert_eq!(ranked.kind, SCRAPE_KIND_COUNTER);
    assert_eq!(
        ranked.samples.len(),
        1,
        "only the configured hook: {ranked:?}"
    );
    assert_eq!(ranked.samples[0].value, "2");
    assert_eq!(
        ranked.samples[0].labels,
        vec![
            ("kind".to_owned(), "hook".to_owned()),
            ("instance".to_owned(), "hns-ranker".to_owned()),
            ("tier".to_owned(), "gold".to_owned()),
        ]
    );
    assert_eq!(family("hns_score_sum").samples[0].value, "8");
    assert_eq!(family("hns_score_count").samples[0].value, "2");
    assert_eq!(family("hns_score_min").kind, SCRAPE_KIND_GAUGE);
    assert_eq!(family("hns_score_min").samples[0].value, "3");
    assert_eq!(family("hns_score_max").samples[0].value, "5");
    assert!(
        families.iter().flat_map(|f| &f.samples).all(|s| !s
            .labels
            .contains(&("instance".to_owned(), "hns-removed".to_owned()))),
        "a hook the generation does not configure is not served"
    );
}
