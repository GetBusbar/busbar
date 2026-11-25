// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_kernel::config::min3::UpstreamCfg;
use busbar_kernel::upstreams::UpstreamDef;
use busbar_plugin_abi::plane as p;

fn definitions() -> ConfiguredUpstreams {
    ConfiguredUpstreams::from_definitions(
        [("one", Some("shared")), ("two", None)]
            .into_iter()
            .map(|(name, resource)| {
                let entry = busbar_contract::json::json!({"url": "https://example.com"});
                let definition = UpstreamDef::from_config(
                    name,
                    &entry,
                    &UpstreamCfg {
                        resource: resource.map(Box::from),
                        ..Default::default()
                    },
                    &busbar_kernel::plugin_config::upstream_anchor,
                )
                .unwrap();
                (name.into(), Arc::new(definition))
            })
            .collect(),
    )
}

#[test]
fn registration_capture_uses_actual_walk_members_and_optional_labels() {
    let definitions = definitions();
    let set = SeatMemberSet::of("seat", &definitions).unwrap();
    let targets = registration_targets("seat", &set, &definitions, false).unwrap();
    assert_eq!(targets.len(), 2);
    assert_eq!(targets[0].group, "seat");
    assert_eq!(targets[0].member, "seat\u{1f}one");
    assert_eq!(targets[0].resource.as_deref(), Some("shared"));
    assert_eq!(targets[1].member, "seat\u{1f}two");
    assert_eq!(targets[1].resource, None);
    assert!(!targets[0].attempt_accounting);
    assert!(registration_targets("other", &set, &definitions, true).is_err());
    assert!(registration_targets(
        "seat",
        &set,
        &ConfiguredUpstreams::from_definitions(BTreeMap::new()),
        true,
    )
    .is_err());
}

#[test]
fn captured_targets_compile_with_the_late_cost_generation_and_actual_capability() {
    // `tokens` names the fixture plane's sum; a plane image declares it in production.
    busbar_kernel::governance::units::install_fixture_plane_units();
    let groups: BTreeMap<String, GroupCfg> = busbar_contract::yaml::from_str(
        "g:\n  limits:\n    - {id: tpm, upstream_resource: seat/shared, tokens: 3, per: minute, per_key: true, enforcement: process}",
    )
    .unwrap();
    let definitions = definitions();
    let set = SeatMemberSet::of("seat", &definitions).unwrap();
    let cost = Arc::new(CostBasis::resolve_parts(None, 0, &groups));
    let captured = |attempt_accounting| CapturedSelectedPolicy {
        groups: groups.clone(),
        targets: registration_targets("seat", &set, &definitions, attempt_accounting).unwrap(),
    };
    assert!(captured(false).compile(cost.clone(), None).is_err());
    let policy = captured(true)
        .compile(cost.clone(), None)
        .unwrap()
        .activate(None, 1, 10)
        .unwrap();
    assert_eq!(policy.cost_generation(), cost.generation());
    let wrong_cost = Arc::new(CostBasis::resolve_parts(None, 0, &BTreeMap::new()));
    assert!(captured(true).compile(wrong_cost, Some(&policy)).is_err());
}

#[test]
fn attempt_usage_support_requires_declared_attempt_classes_and_refuses_the_retired_token_unit() {
    let described = |unit, facts, attempt| {
        let mut frame = Reply::new();
        frame
            .put_pod_tail(
                p::tag::D_USAGE_CLASS,
                &p::UsageClassRec {
                    unit,
                    flags: 0,
                    expected_units: f64::NAN,
                },
                b"custom.physical",
            )
            .unwrap();
        // The class is added by a declared sum: the loader's pin guard refuses a token-unit class
        // no sum adds, and this test is about attempt accounting, not that guard.
        frame
            .put(
                p::tag::D_UNIT_SUM,
                &busbar_plugin_abi::unit_sum::body("physical", &["custom.physical"]).unwrap(),
            )
            .unwrap();
        if attempt {
            frame
                .put(
                    busbar_ports::codec::fallback_wire::words::tag::D_ATTEMPT_CLASS,
                    b"custom.physical",
                )
                .unwrap();
        }
        busbar_plugin_loader::instance::Described {
            kind: KindCode::Plane,
            methods: p::M_UPSTREAM,
            facts,
            items: Records::new(frame.as_bytes())
                .map(|rec| {
                    let rec = rec.unwrap();
                    (rec.tag, rec.body.to_vec())
                })
                .collect(),
            schema: None,
            metrics: Vec::new(),
            endpoint_paths: Box::default(),
        }
    };
    // CN1 (designer ruling DELETE): the loader refuses either fact at load, naming it, so no image
    // the policy captures can state attempt usage.
    assert!(supports_attempt_usage(&described(
        p::UNIT_COUNT,
        busbar_ports::codec::fallback_wire::words::FB_ATTEMPT_USAGE,
        true
    ))
    .unwrap_err()
    .contains("describe.attempt_usage"));
    assert!(supports_attempt_usage(&described(
        p::UNIT_COUNT,
        busbar_ports::codec::fallback_wire::words::FB_PREPARED_ESTIMATES,
        false
    ))
    .unwrap_err()
    .contains("describe.prepared_estimates"));
    assert!(!supports_attempt_usage(&described(p::UNIT_COUNT, 0, false)).unwrap());
    assert!(supports_attempt_usage(&described(
        p::UNIT_COUNT,
        busbar_ports::codec::fallback_wire::words::FB_ATTEMPT_USAGE,
        false
    ))
    .is_err());
    // Unit 2 was UNIT_TOKENS: retired, the describe is refused.
    assert!(supports_attempt_usage(&described(
        2,
        busbar_ports::codec::fallback_wire::words::FB_ATTEMPT_USAGE,
        true
    ))
    .is_err());
    assert!(supports_attempt_usage(&described(2, 0, false)).is_err());
}
