// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;

fn config() -> RootCfg {
    let grammar =
        busbar_kernel::config::Grammar::new(Default::default(), Default::default(), Vec::new());
    let deploy = busbar_kernel::config::deploy_from_yaml_str(
        "store: {module: fixture-store, settings: {}}\nproviders: {}\n",
        &grammar,
    )
    .unwrap();
    busbar_kernel::config::resolve(&deploy, &Default::default()).unwrap()
}

/// A configuration whose plane `instance` keeps its own members `m` and `n` and its own pool `gated`, which
/// attaches the hook `guard`, with the provider catalog the configuration resolved for it.
fn config_with_gated_pool(
    instance: &str,
) -> (
    RootCfg,
    busbar_kernel::plane_driver::provider_catalog::ProviderCatalogs,
) {
    use busbar_kernel::config::grammar::{Item, ItemKind, Standing};
    use busbar_kernel::plane_driver::provider_catalog::ProviderPlane;
    let grammar =
        busbar_kernel::config::Grammar::new(Default::default(), Default::default(), Vec::new())
            .with_items(vec![Item {
                kind: ItemKind::Section,
                name: instance.to_owned(),
                module: format!("stub-{instance}"),
                image: "linked".to_owned(),
                standing: Standing::Counts,
            }]);
    let definitions = busbar_kernel::config::providers::catalog_from_str(
        "p:\n  protocol: wire\n  base_url: https://upstream.example/api\n",
        &grammar,
    )
    .unwrap();
    let deploy = busbar_kernel::config::deploy_from_yaml_str(
        &format!(
            "store: {{module: fixture-store, settings: {{}}}}\nproviders:\n  p: {{api_key: none}}\n\
             {instance}:\n  models:\n    m: {{provider: p}}\n    n: {{provider: p}}\n  pools:\n    gated:\n      \
             members: [m, n]\n      hooks: [guard]\n"
        ),
        &grammar,
    )
    .unwrap();
    let resolved = busbar_kernel::config::resolve_with_provider_planes(
        &deploy,
        &definitions,
        &[ProviderPlane {
            instance: instance.to_owned(),
            image: format!("stub-{instance}"),
            protocols: ["wire".to_owned()].into(),
            schema: r#"{"type":"object","properties":{},"additionalProperties":false}"#.into(),
            member_paths: vec!["/models/*".to_owned()],
            group_paths: vec!["/pools/*".to_owned()],
            words: busbar_contract::member_set::MemberSetWords {
                set: "pool",
                sets: "pools",
                member: "model",
                members: "models",
            },
            want_keys: vec!["context_max".into()],
            settings_schema: Some(LLM_SETTINGS_SCHEMA.into()),
            caller_carriers: Vec::new(),
        }],
    )
    .unwrap_or_else(|errors| panic!("{errors:?}"));
    (resolved.config, resolved.catalogs)
}

fn instance(kind: KindCode, name: &str) -> Configured {
    Configured {
        kind,
        identity: format!("image-{name}"),
        name: name.into(),
        config: b"{}".to_vec().into(),
        limits: Default::default(),
        private_reach: Box::default(),
    }
}

#[test]
fn captured_plan_survives_config_consumption_and_requires_its_exact_plane_set() {
    fn send<T: Send>() {}
    send::<Plan>();
    let cfg = config();
    let instances = [
        instance(KindCode::Plane, "first"),
        instance(KindCode::Plane, "second"),
        instance(KindCode::Hook, "guard"),
    ];
    let plan = Plan::capture(&cfg, &instances).unwrap();
    drop(cfg);
    plan.check_instances(&instances).unwrap();
    let reordered = [
        instance(KindCode::Plane, "second"),
        instance(KindCode::Plane, "first"),
    ];
    plan.check_instances(&reordered).unwrap();
    assert!(plan.check_instances(&instances[..1]).is_err());
    assert!(plan
        .check_instances(&[instance(KindCode::Plane, "replacement")])
        .is_err());
}

#[test]
fn duplicate_plane_names_refuse_capture_and_late_rebinding() {
    let cfg = config();
    let duplicates = [
        instance(KindCode::Plane, "same"),
        instance(KindCode::Plane, "same"),
    ];
    assert!(Plan::capture(&cfg, &duplicates).is_err());
    let plan = Plan::capture(&cfg, &duplicates[..1]).unwrap();
    assert!(plan.check_instances(&duplicates).is_err());
}

#[test]
fn pool_attachment_requires_an_actual_plane_walk() {
    // The gated pool is the plane's own (ROOT-TERM-CUT): only that plane's seat may walk it.
    let (cfg, catalogs) = config_with_gated_pool("missing");
    let refusal = Plan::capture_over(
        &cfg,
        Some(&catalogs),
        &[instance(KindCode::Hook, "missing")],
    )
    .err()
    .unwrap();
    assert!(refusal.contains("no configured plane walk"), "{refusal}");
    assert!(refusal.contains("`gated`"), "{refusal}");
    let refusal = Plan::capture_over(&cfg, Some(&catalogs), &[instance(KindCode::Plane, "other")])
        .err()
        .expect("another plane's seat never walks this plane's pool");
    assert!(refusal.contains("no configured plane walk"), "{refusal}");
    Plan::capture_over(
        &cfg,
        Some(&catalogs),
        &[instance(KindCode::Plane, "missing")],
    )
    .unwrap();
}

/// The llm plane's settings schema, as much of it as says which member keys are the plane's own: a
/// model owns `upstream_model` (its far-end name), `default_max_tokens`, `reasoning` and
/// `prompt_caching`; a pool member owns `reasoning`.
const LLM_SETTINGS_SCHEMA: &str = r##"{"$defs":{"set":{"properties":{"members":{"items":{"properties":{"reasoning":{}}}}}}},"properties":{"models":{"additionalProperties":{"properties":{"upstream_model":{"x-busbar-role":"upstream-name"},"default_max_tokens":{},"reasoning":{},"prompt_caching":{}}}},"pools":{"additionalProperties":{"$ref":"#/$defs/set"}}},"additionalProperties":{"$ref":"#/$defs/set"}}"##;
