// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! W2f: the 1.6.0 pre-release group-limit keys `tokens_input`, `tokens_output`, `tokens_cache_read`,
//! `tokens_cache_write` and `admission` are removed; a config that sets one is refused as an unknown
//! key. `on_exhaustion` came back (SESSION-BUDGET-CUT, owner decision 21 Nov) with `finish` as its
//! only value: its W2f values `finish-unit` and `cut-stream` (and null) stay refused, naming `finish`.
//! The 1.5.5 limit shapes keep parsing.

use super::*;

pub(super) const REMOVED_METRICS: [&str; 4] = [
    "tokens_input",
    "tokens_output",
    "tokens_cache_read",
    "tokens_cache_write",
];

pub(super) const REMOVED_BUDGET_OPTIONS: [(&str, &str); 2] =
    [("admission", "exact"), ("admission", "estimate")];

/// The W2f `on_exhaustion` values: still refused now that the key takes `finish`.
const REMOVED_ON_EXHAUSTION_VALUES: [&str; 3] = ["finish-unit", "cut-stream", "null"];

fn refused(yaml: &str, key: &str) {
    let err = match busbar_contract::yaml::from_str::<GroupCfg>(yaml) {
        Ok(ok) => panic!("`{key}` must be refused, parsed {ok:?}"),
        Err(e) => e.to_string(),
    };
    assert!(
        err.contains(&format!("unknown field `{key}`")),
        "`{key}` must be refused as an unknown key: {err}"
    );
}

#[test]
fn removed_token_class_metrics_are_refused_as_unknown() {
    for key in REMOVED_METRICS {
        let own = format!("limits:\n  - {{ {key}: 7, per: day }}\n");
        refused(&own, key);
        let template = format!("child_default:\n  limits:\n    - {{ {key}: 7, per: day }}\n");
        refused(&template, key);
    }
}

#[test]
fn removed_budget_options_are_refused_as_unknown() {
    for (key, value) in REMOVED_BUDGET_OPTIONS {
        let own = format!("limits:\n  - {{ budget: 5, per: day, {key}: {value} }}\n");
        refused(&own, key);
        let template =
            format!("child_default:\n  limits:\n    - {{ budget: 5, per: day, {key}: {value} }}\n");
        refused(&template, key);
    }
}

#[test]
fn a_1_5_5_shaped_group_still_parses() {
    crate::tests::bind_llm_plane();
    let group: GroupCfg = busbar_contract::yaml::from_str(
        "limits:\n  - { requests: 500, per: minute }\n  - { tokens: 20000000, per: day }\n  \
         - { budget: 1000, per: month, pool: cheap, on_exhaust: downgrade, downgrade_to: value }\n  \
         - { concurrent: 5 }\n",
    )
    .expect("1.5.5's four metrics and its on_exhaust / downgrade_to still parse");
    let metrics: Vec<&str> = group.limits.iter().map(|l| l.metric.as_str()).collect();
    assert_eq!(metrics, ["requests", "tokens", "budget", "concurrent"]);
}

fn refusal_of(yaml: &str) -> String {
    match busbar_contract::yaml::from_str::<GroupCfg>(yaml) {
        Ok(ok) => panic!("{yaml} must be refused, parsed {ok:?}"),
        Err(e) => e.to_string(),
    }
}

#[test]
fn the_removed_on_exhaustion_values_are_refused_naming_finish() {
    for value in REMOVED_ON_EXHAUSTION_VALUES {
        for yaml in [
            format!("limits:\n  - {{ budget: 5, per: day, on_exhaustion: {value} }}\n"),
            format!(
                "child_default:\n  limits:\n    - {{ budget: 5, per: day, on_exhaustion: {value} }}\n"
            ),
        ] {
            let err = refusal_of(&yaml);
            assert!(
                err.contains(&format!("`on_exhaustion: {value}` is not accepted"))
                    && err.contains("the only value is `finish`"),
                "`on_exhaustion: {value}` must be refused naming `finish`: {err}"
            );
        }
    }
}

#[test]
fn on_exhaustion_finish_parses_on_a_budget_limit_and_reads_back() {
    let group: GroupCfg = busbar_contract::yaml::from_str(
        "limits:\n  - { budget: 5, per: day, on_exhaustion: finish }\n  - { budget: 9, per: month }\n",
    )
    .expect("`on_exhaustion: finish` parses on a budget limit");
    assert_eq!(
        group.limits[0].on_exhaustion,
        Some(crate::config::groups::OnExhaustion::Finish)
    );
    assert_eq!(
        group.limits[1].on_exhaustion, None,
        "absent = cut, the default"
    );
    let back = busbar_contract::yaml::to_string(&group.limits[0]).expect("serialize");
    assert!(back.contains("on_exhaustion: finish"), "{back}");
}

#[test]
fn on_exhaustion_is_refused_on_a_limit_that_is_not_a_budget() {
    for limit in [
        "{ tokens: 5, per: day, on_exhaustion: finish }",
        "{ requests: 5, per: day, on_exhaustion: finish }",
        "{ concurrent: 5, on_exhaustion: finish }",
    ] {
        let err = refusal_of(&format!("limits:\n  - {limit}\n"));
        assert!(
            err.contains("`on_exhaustion` is what a dry BUDGET does"),
            "{limit}: {err}"
        );
    }
}

#[test]
fn on_exhaust_finish_is_refused_with_a_hint_naming_on_exhaustion() {
    let err = refusal_of("limits:\n  - { budget: 5, per: day, on_exhaust: finish }\n");
    assert!(
        err.contains("write `on_exhaustion: finish`"),
        "`on_exhaust: finish` must name `on_exhaustion`: {err}"
    );
}
