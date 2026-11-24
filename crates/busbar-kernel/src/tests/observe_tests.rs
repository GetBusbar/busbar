// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

#[test]
fn the_provenance_label_cannot_be_shadowed() {
    let m: busbar_contract::hook_wire::reply::HookMetric =
        serde_json::from_value(serde_json::json!({
            "name": "x_total",
            "type": "counter",
            "labels": {"kind": "somebody-else", "sink": "audit"}
        }))
        .expect("decode");
    let labels = labels_for(Some("the-real-name"), &m);
    let plugin_labels: Vec<_> = labels
        .iter()
        .filter(|l| l.key() == KIND_LABEL)
        .map(|l| l.value())
        .collect();
    assert_eq!(plugin_labels, vec!["the-real-name"]);
    assert!(labels.iter().any(|l| l.key() == "sink"));
}

#[test]
fn a_plugins_own_labels_are_carried() {
    let m: busbar_contract::hook_wire::reply::HookMetric =
        serde_json::from_value(serde_json::json!({
            "name": "x_total",
            "type": "counter",
            "labels": {"sink": "audit", "reason": "full"}
        }))
        .expect("decode");
    let labels = labels_for(Some("p"), &m);
    assert_eq!(labels.len(), 3);
}

#[test]
fn the_fold_validates_through_the_one_hook_validator() {
    let raw = vec![
        // Valid.
        serde_json::json!({"name": "good_total", "type": "counter", "value": 1}),
        // Invalid NAME charset — dropped whole.
        serde_json::json!({"name": "Bad-Name", "type": "counter", "value": 1}),
        // Unknown TYPE — dropped whole.
        serde_json::json!({"name": "other_total", "type": "summary", "value": 1}),
        // Non-finite value cannot even be expressed in JSON, so the validator's finiteness rule is
        // exercised by its own tests; here the missing `type` stands for a structurally bad entry.
        serde_json::json!({"name": "no_type_total"}),
    ];
    let kept = busbar_contract::hook_wire::reply::parse_status_metrics(&raw);
    assert_eq!(kept.len(), 1);
    assert_eq!(kept[0].name, "good_total");
}

fn labels_for(
    plugin: Option<&str>,
    m: &busbar_contract::hook_wire::reply::HookMetric,
) -> Vec<metrics::Label> {
    let provenance = plugin.map(|p| metrics::Label::new(KIND_LABEL, p.to_string()));
    let mut labels: Vec<metrics::Label> = provenance.into_iter().collect();
    if let Some(own) = &m.labels {
        for (k, v) in own {
            if k == KIND_LABEL {
                continue;
            }
            labels.push(metrics::Label::new(k.clone(), v.clone()));
        }
    }
    labels
}

#[test]
fn diagnostic_field_order_skips_unknown_and_repeated_keys_before_the_limit() {
    let mut diagnostic = busbar_contract::observe::PluginDiagnostic::warn("BUSBAR-1", "")
        .field("a", "1")
        .field("b", "2")
        .field("c", "3")
        .field("d", "4");
    diagnostic.order = ["missing", "d", "d", "b"].map(String::from).to_vec();
    let expected = [("d", "4"), ("b", "2"), ("a", "1"), ("c", "3")]
        .map(|(key, value)| (key.to_owned(), value.to_owned()));
    assert_eq!(diagnostic.ordered_fields(), expected);
    for limit in 0..=expected.len() {
        assert_eq!(diagnostic.ordered_fields_up_to(limit), expected[..limit]);
    }
}
