// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The metric registry: rc1's family order, labels, values and windows, and the 87-row catalogue.

use std::time::Duration;

use busbar_plugin_sdk::export::{
    FAMILY_COUNTER, FAMILY_GAUGE, FAMILY_SUMMARY, SAMPLE_COUNT, SAMPLE_QUANTILE, SAMPLE_SUM,
};

use crate::metrics::{Family, Registry, CATALOGUE};

const WORDS: (&str, &str) = ("pool", "model");

fn family<'f>(all: &'f [Family], name: &str) -> &'f Family {
    all.iter().find(|f| f.name == name).expect(name)
}

#[test]
fn the_catalogue_is_rc1s_87_families_each_named_once_with_a_type_and_help() {
    let mut names = std::collections::BTreeSet::new();
    for row in CATALOGUE.lines() {
        let fields: Vec<&str> = row.split('\t').collect();
        let [name, kind, _, help] = fields[..] else {
            panic!("not four fields: {row}");
        };
        assert!(name.starts_with("busbar_") && names.insert(name), "{name}");
        assert!(["counter", "gauge", "histogram"].contains(&kind), "{name}");
        assert!(!help.is_empty(), "{name}");
    }
    assert_eq!(names.len(), 87);
}

#[test]
fn counters_precede_gauges_precede_distributions_each_by_name_then_labels() {
    let r = Registry::default();
    r.observe("busbar_request_duration_seconds", &[("pool", "a")], 0.5);
    r.set("busbar_build_info", &[("version", "1.6.0")], 1.0);
    r.count(
        "busbar_translations_total",
        &[("from", "b"), ("to", "a")],
        1,
    );
    r.count(
        "busbar_translations_total",
        &[("from", "a"), ("to", "b")],
        2,
    );
    r.count("busbar_failovers_total", &[("pool", "a")], 1);
    let all = r.families(WORDS);
    let order: Vec<(u32, &str)> = all.iter().map(|f| (f.kind, f.name.as_str())).collect();
    assert_eq!(
        order,
        [
            (FAMILY_COUNTER, "busbar_failovers_total"),
            (FAMILY_COUNTER, "busbar_translations_total"),
            (FAMILY_GAUGE, "busbar_build_info"),
            (FAMILY_SUMMARY, "busbar_request_duration_seconds"),
        ]
    );
    let values: Vec<f64> = all[1].samples.iter().map(|s| s.value).collect();
    assert_eq!(values, [2.0, 1.0], "series by their labels");
}

#[test]
fn a_series_adds_up_and_an_unstated_label_is_left_out() {
    let r = Registry::default();
    let labels = [("", "a"), ("reason", "x")];
    assert_eq!(r.count("busbar_failovers_total", &labels, 2), Some(0));
    assert_eq!(
        r.count("busbar_failovers_total", &[("reason", "x")], 3),
        Some(2)
    );
    let all = r.families(WORDS);
    let [only] = &family(&all, "busbar_failovers_total").samples[..] else {
        panic!("one series: {all:?}");
    };
    assert_eq!(only.value, 5.0);
    assert_eq!(only.labels, [("reason".to_owned(), "x".to_owned())]);
}

#[test]
fn a_total_never_goes_down_and_a_repeated_label_keeps_its_last_value() {
    let r = Registry::default();
    r.total("busbar_plugin_breaker_trips_total", &[], 4);
    r.total("busbar_plugin_breaker_trips_total", &[], 3);
    r.set(
        "busbar_key_spend_cents",
        &[("key", "k"), ("key", "label")],
        7.0,
    );
    let all = r.families(WORDS);
    assert_eq!(
        family(&all, "busbar_plugin_breaker_trips_total").samples[0].value,
        4.0
    );
    assert_eq!(
        family(&all, "busbar_key_spend_cents").samples[0].labels,
        [("key".to_owned(), "label".to_owned())]
    );
}

#[test]
fn a_help_text_reads_the_planes_words() {
    let r = Registry::default();
    r.count("busbar_failovers_total", &[], 1);
    r.count("busbar_plugin_ledger_unpriced_total", &[], 1);
    let all = r.families(WORDS);
    let help = |name| family(&all, name).help.as_str();
    assert_eq!(
        help("busbar_failovers_total"),
        "Failover events, by pool and reason"
    );
    assert_eq!(help("busbar_plugin_ledger_unpriced_total"), "");
}

#[test]
fn a_distribution_states_seven_quantiles_its_sum_and_its_count() {
    let r = Registry::default();
    for value in [1.0, 2.0, 3.0] {
        r.observe("busbar_request_duration_seconds", &[], value);
    }
    let all = r.families(WORDS);
    let samples = &family(&all, "busbar_request_duration_seconds").samples;
    let quantiles = samples.iter().filter(|s| s.role == SAMPLE_QUANTILE);
    let bounds: Vec<f64> = quantiles.map(|s| s.bound).collect();
    assert_eq!(bounds, [0.0, 0.5, 0.9, 0.95, 0.99, 0.999, 1.0]);
    assert_eq!((samples[0].value, samples[6].value), (1.0, 3.0));
    assert!((samples[1].value - 2.0).abs() < 0.001, "{samples:?}");
    assert_eq!((samples[7].role, samples[7].value), (SAMPLE_SUM, 6.0));
    assert_eq!((samples[8].role, samples[8].value), (SAMPLE_COUNT, 3.0));
}

#[test]
fn quantiles_leave_the_window_and_the_sum_and_count_stay() {
    let r = Registry::default();
    r.retain(Some(Duration::from_millis(3)));
    r.observe("busbar_request_duration_seconds", &[], 9.0);
    std::thread::sleep(Duration::from_millis(20));
    let all = r.families(WORDS);
    let samples = &family(&all, "busbar_request_duration_seconds").samples;
    assert_eq!(samples[6].value, 0.0, "the window is empty");
    assert_eq!((samples[7].value, samples[8].value), (9.0, 1.0));
}

#[test]
fn nothing_is_recorded_while_telemetry_is_off() {
    let r = Registry::default();
    r.retain(None);
    assert_eq!(r.count("busbar_failovers_total", &[], 1), None);
    assert!(r.families(WORDS).is_empty());
}
