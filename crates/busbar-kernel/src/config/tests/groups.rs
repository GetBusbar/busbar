// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

const FROZEN_METRIC_WORDS: [&str; 4] = ["requests", "tokens", "budget", "concurrent"];

/// 1.5.5's four metrics, as the removed `LimitMetric::ALL` listed them.
const ALL: [LimitMetric; 4] = [
    LimitMetric::Requests,
    LimitMetric::Unit("tokens"),
    LimitMetric::Budget,
    LimitMetric::Concurrent,
];

fn refusal(yaml: &str) -> String {
    match busbar_contract::yaml::from_str::<LimitCfg>(yaml) {
        Ok(ok) => panic!("expected a refusal, parsed {ok:?}"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn selected_limit_roundtrip_keeps_complete_scope_and_maximum_amount() {
    for metric in ["requests", "tokens"] {
        let source = format!("{{id: Rule, upstream_resource: plane/a/b, per_key: true, enforcement: process, {metric}: 18446744073709551615, per: minute}}");
        let row: LimitCfg = busbar_contract::yaml::from_str(&source).unwrap();
        assert_eq!(row.amount, u64::MAX);
        assert!(row.scope.is_none());
        let encoded = busbar_contract::yaml::to_string(&row).unwrap();
        for word in ["Rule", "plane/a/b", "per_key", "enforcement", "process"] {
            assert!(encoded.contains(word), "missing {word}: {encoded}");
        }
        assert_eq!(
            busbar_contract::yaml::from_str::<LimitCfg>(&encoded).unwrap(),
            row
        );
    }
}

#[test]
fn selected_limit_scope_cannot_fall_back_to_ordinary_limit() {
    for suffix in [
        "",
        ", per_key: false, enforcement: process",
        ", per_key: true",
        ", per_key: true, enforcement: hard",
        ", per_key: true, enforcement: global",
        ", per_key: true, enforcement: process, pool: p",
        ", per_key: true, enforcement: process, on_exhaust: block",
        ", per_key: true, enforcement: process, downgrade_to: p",
    ] {
        let source =
            format!("{{id: r, upstream_resource: plane/r, requests: 1, per: minute{suffix}}}");
        assert!(
            busbar_contract::yaml::from_str::<LimitCfg>(&source).is_err(),
            "{source}"
        );
    }
    for source in [
        "{id: r, requests: 1, per: minute}",
        "{upstream_resource: plane/r, per_key: true, enforcement: process, requests: 1, per: minute}",
        "{id: r, upstream_resource: plane/r, per_key: true, enforcement: process, budget: 1, per: minute}",
        "{id: r, upstream_resource: plane/r, per_key: true, enforcement: process, concurrent: 1}",
        "{id: r, upstream_resource: plane/r, per_key: true, enforcement: process, tokens: 1, per: hour}",
        "{id: r, upstream_resource: plane/r, per_key: true, enforcement: process, requests: -1, per: minute}",
        "{id: r, id: s, upstream_resource: plane/r, per_key: true, enforcement: process, requests: 1, per: minute}",
    ] {
        assert!(busbar_contract::yaml::from_str::<LimitCfg>(source).is_err(), "{source}");
    }
}

#[test]
fn selected_rule_ids_are_unique_across_metrics_in_each_group() {
    let groups = busbar_contract::yaml::from_str("team:\n  limits:\n    - {id: same, upstream_resource: p/r, per_key: true, enforcement: process, requests: 1, per: minute}\n    - {id: same, upstream_resource: p/r, per_key: true, enforcement: process, tokens: 2, per: minute}").unwrap();
    let mut errors = Vec::new();
    validate_groups(&groups, &|_| true, &mut errors);
    assert!(
        errors.iter().any(|error| error.contains("same")),
        "{errors:?}"
    );
}

/// The selected-resource rate rule (`id`, `upstream_resource`, `per_key`, `enforcement: process`)
/// was never released: no loadable plane could enforce it, so a `groups.<g>.limits[]` entry (or a
/// `child_default` one) carrying any of its four keys is refused at config read, naming the
/// retirement and the key, never accepted and silently ignored and never a bare unknown key.
#[test]
fn a_selected_rate_rule_is_refused_by_name() {
    const RULE: &str =
        "id: r, upstream_resource: p/r, per_key: true, enforcement: process, requests: 1, per: minute";
    let cases: [(String, &[&str]); 5] = [
        (
            format!("{{{RULE}}}"),
            &["id", "upstream_resource", "per_key", "enforcement"],
        ),
        ("{id: r, requests: 1, per: minute}".into(), &["id"]),
        (
            "{upstream_resource: p/r, requests: 1, per: minute}".into(),
            &["upstream_resource"],
        ),
        (
            "{per_key: true, requests: 1, per: minute}".into(),
            &["per_key"],
        ),
        (
            "{enforcement: process, requests: 1, per: minute}".into(),
            &["enforcement"],
        ),
    ];
    for (limit, keys) in cases {
        for yaml in [
            format!("team:\n  limits:\n    - {limit}\n"),
            format!("team:\n  child_default:\n    limits:\n      - {limit}\n"),
        ] {
            let err = match busbar_contract::yaml::from_str::<BTreeMap<String, GroupCfg>>(&yaml) {
                Ok(ok) => panic!("a selected rate rule must be refused at read, parsed {ok:?}"),
                Err(e) => e.to_string(),
            };
            assert!(
                err.contains("selected-resource rate rules were never released"),
                "{yaml}: the refusal must name the retirement: {err}"
            );
            assert!(
                keys.iter().any(|key| err.contains(&format!("`{key}`"))),
                "{yaml}: the refusal must name the key: {err}"
            );
            assert!(
                !err.contains("unknown field"),
                "{yaml}: not a bare unknown key: {err}"
            );
        }
    }
}

#[test]
fn the_unknown_field_list_is_1_5_5s() {
    crate::tests::bind_llm_plane();
    let got = refusal("{ requests: 1, per: day, bogus: 1 }");
    assert!(
        got.contains(
            "unknown field `bogus`, expected one of `requests`, `tokens`, `budget`, \
             `concurrent`, `per`, `pool`, `on_exhaust`, `downgrade_to`"
        ),
        "BOOT-P29 refusal does not keep 1.5.5's list: {got}"
    );
    assert!(
        !got.contains("tokens_input")
            && !got.contains("admission")
            && !got.contains("on_exhaustion"),
        "BOOT-P29 lists a removed 1.6.0 key: {got}"
    );
}

#[test]
fn the_no_metric_key_refusal_is_1_5_5s() {
    let got = refusal("{ per: day }");
    assert!(
        got.contains(
            "a limit needs exactly one metric key (requests | tokens | budget | concurrent)"
        ),
        "BOOT-P20 refusal does not list 1.5.5's four metrics: {got}"
    );
}

#[test]
fn the_expecting_line_is_1_5_5s() {
    crate::tests::bind_llm_plane();
    let got = refusal("requests");
    assert!(
        got.contains(
            "expected a limit map `{ <metric>: <amount>, per: <window>, pool: <name> }` where \
             <metric> is one of requests|tokens|budget|concurrent and <window> one of \
             minute|hour|day|month|total (omit `per` for concurrent; `pool` is optional and \
             scopes the limit to one pool's traffic)"
        ),
        "BOOT-P30 refusal does not list 1.5.5's four metrics: {got}"
    );
}

#[test]
fn the_four_frozen_metrics_still_parse() {
    for word in FROZEN_METRIC_WORDS {
        let yaml = if word == "concurrent" {
            format!("{{ {word}: 7 }}")
        } else {
            format!("{{ {word}: 7, per: day }}")
        };
        let parsed: LimitCfg = busbar_contract::yaml::from_str(&yaml)
            .unwrap_or_else(|e| panic!("`{word}` no longer parses: {e}"));
        assert_eq!(parsed.metric.as_str(), word);
        assert_eq!(parsed.amount, 7);
    }
}

/// A minimal valid value for each `LIMIT_KEYS` entry. A key missing here fails the guard below.
fn minimal_value(key: &str) -> &'static str {
    match key {
        "per" => "day",
        "pool" | "downgrade_to" => "p",
        "on_exhaust" => "block",
        "id" => "r",
        "upstream_resource" => "p/r",
        "per_key" => "true",
        "enforcement" => "process",
        k if LimitMetric::from_key(k).is_some() => "1",
        other => panic!("no minimal value for limit key `{other}`; add one"),
    }
}

#[test]
fn limit_tables_agree() {
    for m in ALL {
        assert!(
            limit_keys().contains(&m.as_str()),
            "metric `{}` is missing from LIMIT_KEYS",
            m.as_str()
        );
    }
    for key in limit_keys() {
        let yaml = format!("{{ {key}: {} }}", minimal_value(key));
        if let Err(e) = busbar_contract::yaml::from_str::<LimitCfg>(&yaml) {
            let e = e.to_string();
            assert!(
                !e.contains("unknown field"),
                "LIMIT_KEYS lists `{key}` but the parser refuses it as unknown: {e}"
            );
        }
    }
    let got = refusal("{ requests: 1, per: day, bogus: 1 }");
    let listed: Vec<&str> = got
        .split_once("expected one of ")
        .and_then(|(_, rest)| rest.split(" at line ").next())
        .map(|list| list.split(", ").map(|key| key.trim_matches('`')).collect())
        .unwrap_or_default();
    for key in limit_keys() {
        assert!(listed.contains(key), "BOOT-P29 omits `{key}`: {got}");
    }
}

#[test]
fn every_metric_is_in_all() {
    // Exhaustive on purpose (no `_`): a new metric fails to compile here until placed in ALL.
    fn idx(m: LimitMetric) -> usize {
        match m {
            LimitMetric::Requests => 0,
            LimitMetric::Unit(_) => 1,
            LimitMetric::Budget => 2,
            LimitMetric::Concurrent => 3,
        }
    }
    assert_eq!(ALL.len(), 4);
    for m in ALL {
        assert_eq!(ALL[idx(m)], m);
        assert_eq!(LimitMetric::from_key(m.as_str()), Some(m));
    }
}

/// Install a made-up sum `name` over the fixture classes, under a plane no other test names.
fn declare_sum(name: &str) {
    use crate::governance::units::{install_unit_sums, UnitSum};
    install_unit_sums(vec![UnitSum {
        name: name.into(),
        plane: "s5-limit-grammar".into(),
        fallback: false,
        classes: ["widgets", "gadgets"]
            .iter()
            .map(|class| Box::<str>::from(*class))
            .collect(),
    }])
    .unwrap();
}

#[test]
fn a_declared_sum_is_a_limit_metric_and_round_trips() {
    crate::tests::bind_llm_plane();
    declare_sum("gadget_points");
    let parsed: LimitCfg =
        busbar_contract::yaml::from_str("{ gadget_points: 50, per: minute }").unwrap();
    assert_eq!(parsed.metric, LimitMetric::Unit("gadget_points"));
    assert_eq!(parsed.metric.as_str(), "gadget_points");
    assert_eq!(parsed.amount, 50);
    assert_eq!(parsed.per, Some(LimitWindow::Minute));
    let encoded = busbar_contract::yaml::to_string(&parsed).unwrap();
    assert_eq!(encoded.trim(), "gadget_points: 50\nper: minute");
    assert_eq!(
        busbar_contract::yaml::from_str::<LimitCfg>(&encoded).unwrap(),
        parsed
    );
    // The check order keeps a unit between requests and budget.
    assert!(LimitMetric::Requests < parsed.metric && parsed.metric < LimitMetric::Budget);
    // Two unit keys are two metric keys.
    let got = refusal("{ gadget_points: 1, tokens: 2, per: day }");
    assert!(got.contains("exactly ONE metric key"), "{got}");
    // The unknown-key refusal lists the declared name among the metrics, behind 1.5.5's order.
    let got = refusal("{ requests: 1, per: day, bogus: 1 }");
    assert!(
        got.contains(
            "unknown field `bogus`, expected one of `requests`, `tokens`, `gadget_points`, \
             `budget`, `concurrent`, `per`, `pool`"
        ),
        "{got}"
    );
}

#[test]
fn a_1_5_5_limit_writes_back_byte_identically() {
    let parsed: LimitCfg =
        busbar_contract::yaml::from_str("{ tokens: 20000000, per: day }").unwrap();
    assert_eq!(parsed.metric, LimitMetric::Unit("tokens"));
    let encoded = busbar_contract::yaml::to_string(&parsed).unwrap();
    assert_eq!(encoded.trim(), "tokens: 20000000\nper: day");
    assert_eq!(
        busbar_contract::yaml::from_str::<LimitCfg>(&encoded).unwrap(),
        parsed
    );
}

#[test]
fn an_undeclared_unit_name_is_refused_as_an_unknown_key() {
    crate::tests::bind_llm_plane();
    let got = refusal("{ gizmo_points: 5, per: hour }");
    assert!(
        got.contains(
            "unknown field `gizmo_points`, expected one of `requests`, `tokens`, `budget`, \
             `concurrent`, `per`, `pool`, `on_exhaust`, `downgrade_to`"
        ),
        "{got}"
    );
}

#[test]
fn a_sum_named_like_a_setting_key_never_takes_the_setting_key() {
    crate::tests::bind_llm_plane();
    // `pool` is a valid sum name to the declaration, but in a limit map it stays the scope key.
    declare_sum("pool");
    let parsed: LimitCfg =
        busbar_contract::yaml::from_str("{ requests: 1, per: day, pool: p }").unwrap();
    assert_eq!(parsed.metric, LimitMetric::Requests);
    assert_eq!(parsed.scope.as_ref().map(|s| s.value.as_str()), Some("p"));
    assert_eq!(LimitMetric::from_key("pool"), None);
}

/// Install the made-up sum `widget_points` under a plane no other test names, for the budget
/// grammar tests below.
fn declare_budget_unit() {
    use crate::governance::units::{install_unit_sums, UnitSum};
    install_unit_sums(vec![UnitSum {
        name: "widget_points".into(),
        plane: "b1-budget-grammar".into(),
        fallback: false,
        classes: ["widgets", "gadgets"]
            .iter()
            .map(|class| Box::<str>::from(*class))
            .collect(),
    }])
    .unwrap();
}

#[test]
fn a_budget_of_a_unit_keeps_the_registry_name_and_writes_it_back() {
    declare_budget_unit();
    let parsed: LimitCfg = busbar_contract::yaml::from_str(
        "{ budget: 10000, of: widget_points, per: month, on_exhaustion: finish }",
    )
    .unwrap();
    assert_eq!(parsed.metric, LimitMetric::Budget);
    assert_eq!(parsed.amount, 10000);
    assert_eq!(parsed.of, Some("widget_points"));
    assert_eq!(parsed.per, Some(LimitWindow::Month));
    assert_eq!(parsed.on_exhaustion, Some(OnExhaustion::Finish));
    // The name is the declaration's own text, not a copy.
    assert!(std::ptr::eq(
        parsed.of.unwrap(),
        crate::governance::units::unit_name("widget_points").unwrap()
    ));
    let encoded = busbar_contract::yaml::to_string(&parsed).unwrap();
    assert_eq!(
        encoded.trim(),
        "budget: 10000\nof: widget_points\nper: month\non_exhaustion: finish"
    );
    assert_eq!(
        busbar_contract::yaml::from_str::<LimitCfg>(&encoded).unwrap(),
        parsed
    );
}

#[test]
fn a_money_budget_names_no_unit_and_writes_back_byte_identically() {
    let parsed: LimitCfg =
        busbar_contract::yaml::from_str("{ budget: 1000000, per: month }").unwrap();
    assert_eq!(parsed.metric, LimitMetric::Budget);
    assert_eq!(parsed.of, None);
    let encoded = busbar_contract::yaml::to_string(&parsed).unwrap();
    assert_eq!(encoded.trim(), "budget: 1000000\nper: month");
}

#[test]
fn of_is_refused_beside_any_metric_but_budget() {
    declare_budget_unit();
    for yaml in [
        "{ requests: 1, of: widget_points, per: day }",
        "{ widget_points: 1, of: widget_points, per: day }",
        "{ concurrent: 1, of: widget_points }",
    ] {
        let got = refusal(yaml);
        assert!(
            got.contains("`of` names the unit a BUDGET counts"),
            "{yaml}: {got}"
        );
    }
}

#[test]
fn a_budget_of_no_declared_unit_is_refused_listing_the_units() {
    declare_budget_unit();
    let got = refusal("{ budget: 1, of: gizmo_points, per: day }");
    assert!(
        got.contains("`gizmo_points` is not a unit any admitted plane ledgers; the units are: "),
        "{got}"
    );
    assert!(
        got.contains("tokens") && got.contains("widget_points"),
        "{got}"
    );
}

#[test]
fn a_budget_of_a_unit_validates_its_exhaustion_settings_as_money_does() {
    crate::tests::bind_llm_plane();
    declare_budget_unit();
    let got = refusal("{ budget: 5, of: widget_points, per: day, on_exhaust: downgrade }");
    assert!(got.contains("requires `downgrade_to: <pool>`"), "{got}");
    let got = refusal(
        "{ budget: 5, of: widget_points, per: day, on_exhaust: downgrade, downgrade_to: b }",
    );
    assert!(got.contains("requires a `pool:` scope"), "{got}");
    let parsed: LimitCfg = busbar_contract::yaml::from_str(
        "{ budget: 5, of: widget_points, per: day, pool: a, on_exhaust: downgrade, downgrade_to: b }",
    )
    .unwrap();
    assert_eq!(parsed.of, Some("widget_points"));
    assert_eq!(parsed.on_exhaust, Some(OnExhaust::Downgrade));
    assert_eq!(
        parsed.downgrade_to.as_ref().map(|s| s.value.as_str()),
        Some("b")
    );
    let got = refusal("{ budget: 5, of: widget_points, per: day, on_exhaustion: cut-stream }");
    assert!(
        got.contains("`on_exhaustion: cut-stream` is not accepted"),
        "{got}"
    );
}
