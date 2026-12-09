// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_kernel::config::{self, Grammar};
use busbar_kernel::plane_driver::provider_catalog::ProviderPlane;

fn configured() -> (RootCfg, CatalogPlan) {
    configured_resource(None)
}

/// ROOT-TERM-CUT: the plane `chat` keeps its own member `m` and its own groups `fast` and `slow` in
/// its block (members at `/models/*`, groups under the block's reserved `pools:`); core's document
/// names no `models:`/`pools:` of its own.
fn configured_resource(resource: Option<&str>) -> (RootCfg, CatalogPlan) {
    configured_provider(resource, "{api_key: none}")
}

/// As [`configured_resource`], with the operator's `providers.p` entry written as `entry`.
fn configured_provider(resource: Option<&str>, entry: &str) -> (RootCfg, CatalogPlan) {
    use busbar_kernel::config::grammar::{Item, ItemKind, Standing};
    let grammar =
        Grammar::new(Default::default(), Default::default(), Vec::new()).with_items(vec![Item {
            kind: ItemKind::Section,
            name: "chat".to_owned(),
            module: "stub-chat".to_owned(),
            image: "linked".to_owned(),
            standing: Standing::Counts,
        }]);
    let resource = resource
        .map(|value| format!(", resource: {value}"))
        .unwrap_or_default();
    let source = format!("providers:\n  p: {entry}\nchat:\n  models:\n    m: {{provider: p, upstream_model: wire-model, max_concurrent: 2, attempt_timeout_ms: 113{resource}}}\n  pools:\n    fast: {{members: [{{model: m, context_max: 4096, attempt_timeout_ms: 37}}]}}\n    slow: {{members: [m]}}\n");
    let deploy = config::deploy_from_yaml_str(&source, &grammar).unwrap();
    let defs = config::providers::catalog_from_str(
        "p:\n  protocol: wire\n  base_url: https://127.0.0.1/api\n  path: /chat\n",
        &grammar,
    )
    .unwrap();
    let planes = [ProviderPlane {
        instance: "chat".into(),
        image: "actual-image".into(),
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
    }];
    let mut result = config::resolve_with_provider_planes(&deploy, &defs, &planes).unwrap();
    let plan = result.catalogs.remove("chat").unwrap();
    (result.config, plan)
}

#[test]
fn actual_model_definition_and_target_retain_only_the_configured_resource() {
    for resource in [None, Some("shared-model")] {
        let (cfg, plan) = configured_resource(resource);
        let staged = stage(&cfg, &plan, &allocated(&plan)).unwrap();
        assert!(!plan.targets().is_empty(), "the fixture plans targets");
        assert!(
            staged.rows.keys().eq(plan.targets().keys()),
            "all targets are staged"
        );
        for row in staged.rows.values() {
            assert_eq!(row.definition.resource.as_deref(), resource);
            assert_eq!(row.target.resource.as_deref(), resource);
        }
    }
}

#[test]
fn staged_member_policy_keeps_the_resolved_catalog_values() {
    let (cfg, plan) = configured();
    let staged = stage(&cfg, &plan, &allocated(&plan)).unwrap();
    for (key, row) in &staged.rows {
        let target = plan.target(&key.0, &key.1).unwrap();
        assert_eq!(row.attempt_timeout_ms, target.attempt_timeout_ms);
        // The exact source for the exact mode (BYOK-MODEL, designer 2A-sec T6): a Connection or Caller
        // mismatch fails, not only an Operator one.
        use busbar_contract::config::UpstreamCreds;
        use busbar_kernel::auth_bindings::caller_source::UpstreamCredentialSource;
        let expected = match target.credential_mode {
            UpstreamCreds::Own => UpstreamCredentialSource::Operator,
            UpstreamCreds::Connection => UpstreamCredentialSource::Connection,
            UpstreamCreds::Passthrough => UpstreamCredentialSource::Caller(
                target
                    .caller_carrier
                    .clone()
                    .expect("assembly fixed the carrier of a passthrough member"),
            ),
        };
        assert_eq!(row.source, expected);
    }
    let fast = plan.select("fast").unwrap();
    let slow = plan.select("slow").unwrap();
    assert_eq!(
        staged.rows[&(fast.into(), "chat\u{1f}m".into())].attempt_timeout_ms,
        Some(37)
    );
    // The window the member carries under its plane's want key is the resolved target's (and the
    // walked member's capacity), not a staged row's.
    assert_eq!(
        plan.target(fast, "chat\u{1f}m").unwrap().context_max,
        Some(4096)
    );
    assert_eq!(
        staged.rows[&(slow.into(), "chat\u{1f}m".into())].attempt_timeout_ms,
        Some(113)
    );
}

fn allocated(plan: &CatalogPlan) -> Allocations {
    plan.targets()
        .keys()
        .enumerate()
        .map(|(i, key)| {
            (
                key.clone(),
                Allocation {
                    destination: DestinationId::new(100 + i as u64),
                    need: NeedId(100 + i as u32),
                    upgrade_need: NeedId(200 + i as u32),
                    upstream: format!("catalog-{i}").into(),
                },
            )
        })
        .collect()
}

fn empty_registration() -> (ConfiguredUpstreams, SeatMemberSet) {
    let definitions = ConfiguredUpstreams::default();
    let set = SeatMemberSet::of("chat", &definitions).unwrap();
    (definitions, set)
}

fn stage(
    cfg: &RootCfg,
    plan: &CatalogPlan,
    allocations: &Allocations,
) -> Result<StagedCatalog, String> {
    let (definitions, registrations) = empty_registration();
    prepare(
        cfg,
        plan,
        allocations,
        &registrations,
        &definitions,
        &ProviderBindings::default(),
        &BTreeMap::new(),
    )
}

#[test]
fn catalog_route_requires_the_actual_roots_allocation_for_every_pair() {
    let (cfg, plan) = configured();
    let mut allocations = allocated(&plan);
    allocations.remove(plan.targets().keys().next().unwrap());
    assert!(
        matches!(stage(&cfg, &plan, &allocations), Err(error) if error.contains("missing allocation"))
    );
    let mut allocations = allocated(&plan);
    allocations.insert(
        ("unowned-pool".into(), "chat\u{1f}m".into()),
        Allocation {
            destination: DestinationId::new(999),
            need: NeedId(999),
            upgrade_need: NeedId(998),
            upstream: "unowned".into(),
        },
    );
    assert!(
        matches!(stage(&cfg, &plan, &allocations), Err(error) if error.contains("unowned allocation"))
    );
}

#[test]
fn catalog_destinations_and_needs_do_not_alias_each_other_or_registrations() {
    let (cfg, plan) = configured();
    let keys: Vec<_> = plan.targets().keys().cloned().collect();
    let mut allocations = allocated(&plan);
    let duplicate = allocations[&keys[0]].destination;
    allocations.get_mut(&keys[1]).unwrap().destination = duplicate;
    assert!(
        matches!(stage(&cfg, &plan, &allocations), Err(error) if error.contains("destination collision"))
    );
    let mut allocations = allocated(&plan);
    let duplicate = allocations[&keys[0]].need;
    allocations.get_mut(&keys[1]).unwrap().need = duplicate;
    assert!(
        matches!(stage(&cfg, &plan, &allocations), Err(error) if error.contains("need collision"))
    );
    let mut allocations = allocated(&plan);
    let duplicate = allocations[&keys[0]].upstream.clone();
    allocations.get_mut(&keys[1]).unwrap().upstream = duplicate;
    assert!(
        matches!(stage(&cfg, &plan, &allocations), Err(error) if error.contains("upstream name collision"))
    );
}

#[test]
fn actual_definition_is_retained_in_the_model_table_and_exact_target_association() {
    let (cfg, plan) = configured_provider(None, "{api_key: none, allow_private: true}");
    let allocations = allocated(&plan);
    let staged = stage(&cfg, &plan, &allocations).unwrap();
    assert!(!plan.targets().is_empty(), "the fixture plans targets");
    assert!(
        staged.rows.keys().eq(plan.targets().keys()),
        "all targets are staged"
    );
    for (key, row) in &staged.rows {
        // The staged upstreams table went with its unread fields (d86e447ebb); the target still
        // retains the row's exact definition.
        assert!(Arc::ptr_eq(
            row.target.definition.as_ref().unwrap().as_arc(),
            &row.definition,
        ));
        assert_eq!(row.allocation.destination, allocations[key].destination);
        assert_eq!(
            row.target.registered_upstream.as_deref(),
            Some(row.definition.name.as_ref())
        );
        assert_eq!(row.definition.url.as_deref(), Some("https://127.0.0.1/api"));
        assert!(row.definition.allow_private);
        assert!(row.definition.auth.is_none());
        assert!(
            matches!(&row.target.identity, TargetIdentity::Catalog { wire_format, wire_name } if wire_format.as_ref()=="wire" && wire_name.as_ref()=="wire-model")
        );
    }
    // Catalog URL facts do not manufacture an entry in the independently supplied CHANNEL table.
    let (registrations, _) = empty_registration();
    assert!(registrations.is_empty());
}

#[test]
fn keyless_selection_is_explicit_and_same_model_shares_real_capacity_across_pools() {
    let (cfg, plan) = configured();
    let mut staged = stage(&cfg, &plan, &allocated(&plan)).unwrap();
    let rows = staged.take_auth_rows();
    assert_eq!(rows.len(), plan.targets().len());
    assert!(rows
        .iter()
        .all(|row| matches!(row.selection, Selection::None)));
    let mut limits = staged.capacity.values();
    let first = limits.next().unwrap();
    assert_eq!(first.available_permits(), 2);
    assert!(limits.all(|limit| Arc::ptr_eq(first, limit)));
    let one = first.try_acquire().unwrap();
    let two = first.try_acquire().unwrap();
    assert!(first.try_acquire().is_err());
    drop((one, two));
    assert_eq!(first.available_permits(), 2);
}

#[test]
fn required_credential_never_becomes_none_when_the_binding_is_missing() {
    let (mut cfg, plan) = configured();
    cfg.providers.get_mut("p").unwrap().api_key =
        busbar_contract::yaml::from_str("{module: real-configured-secret, settings: {slot: key}}")
            .unwrap();
    assert!(
        matches!(stage(&cfg, &plan, &allocated(&plan)), Err(error) if error.contains("required provider binding"))
    );
}

#[test]
fn a_catalog_url_with_userinfo_does_not_become_a_model_route() {
    let (mut cfg, plan) = configured();
    cfg.providers.get_mut("p").unwrap().base_url =
        "https://user:DO_NOT_ECHO@upstream.example".into();
    let error = match stage(&cfg, &plan, &allocated(&plan)) {
        Ok(_) => panic!("userinfo accepted"),
        Err(error) => error,
    };
    assert!(
        error.contains("`providers.p.base_url` carries userinfo"),
        "{error}"
    );
    assert!(!error.contains("DO_NOT_ECHO"));
}

#[test]
fn a_members_base_url_userinfo_reaches_its_attempts_only_through_its_binding() {
    // P094: credentials in a provider URL are not restored from 1.5.5; the provider is refused at
    // load, its setting named, its secret never repeated, and the operator told where it goes.
    let (mut cfg, plan) = configured();
    cfg.providers.get_mut("p").unwrap().base_url =
        "https://svcuser:hunter2-P4ss@upstream.example/v1".into();
    let error = match stage(&cfg, &plan, &allocated(&plan)) {
        Ok(_) => panic!("a provider URL's userinfo became a model route"),
        Err(error) => error,
    };
    assert!(
        error.contains("`providers.p.base_url`"),
        "the refusal names the setting: {error}"
    );
    assert!(
        !error.contains("hunter2") && !error.contains("svcuser"),
        "the refusal repeats the userinfo: {error}"
    );
    assert!(
        error.contains("`providers.p.api_key`"),
        "the refusal names the provider's auth binding the credential moves to: {error}"
    );
}

#[test]
fn catalog_allocations_cannot_reuse_an_actual_registration_destination_or_need() {
    let (cfg, plan) = configured();
    let entry = json::parse_value(br#"{"url":"https://registered.example"}"#).unwrap();
    let definition = Arc::new(
        UpstreamDef::from_config(
            "registered",
            &entry,
            &UpstreamCfg::default(),
            &busbar_kernel::plugin_config::upstream_anchor,
        )
        .unwrap(),
    );
    let definitions =
        ConfiguredUpstreams::from_definitions([(definition.name.clone(), definition)].into());
    let registrations = SeatMemberSet::of("chat", &definitions).unwrap();
    let first = plan.targets().keys().next().unwrap();
    let mut allocations = allocated(&plan);
    allocations.get_mut(first).unwrap().destination = registrations.members[0].destination;
    assert!(
        matches!(prepare(&cfg,&plan,&allocations,&registrations,&definitions,&ProviderBindings::default(),&BTreeMap::new()), Err(error) if error.contains("destination collision"))
    );
    let mut allocations = allocated(&plan);
    allocations.get_mut(first).unwrap().need = registrations.members[0].need;
    assert!(
        matches!(prepare(&cfg,&plan,&allocations,&registrations,&definitions,&ProviderBindings::default(),&BTreeMap::new()), Err(error) if error.contains("need collision"))
    );
    let mut allocations = allocated(&plan);
    allocations.get_mut(first).unwrap().upstream = "registered".into();
    assert!(
        matches!(prepare(&cfg,&plan,&allocations,&registrations,&definitions,&ProviderBindings::default(),&BTreeMap::new()), Err(error) if error.contains("upstream name collision"))
    );
}

/// The llm plane's settings schema, as much of it as says which member keys are the plane's own: a
/// model owns `upstream_model` (its far-end name), `default_max_tokens`, `reasoning` and
/// `prompt_caching`; a pool member owns `reasoning`.
const LLM_SETTINGS_SCHEMA: &str = r##"{"$defs":{"set":{"properties":{"members":{"items":{"properties":{"reasoning":{}}}}}}},"properties":{"models":{"additionalProperties":{"properties":{"upstream_model":{"x-busbar-role":"upstream-name"},"default_max_tokens":{},"reasoning":{},"prompt_caching":{}}}},"pools":{"additionalProperties":{"$ref":"#/$defs/set"}}},"additionalProperties":{"$ref":"#/$defs/set"}}"##;

/// The private reach of a configured provider: only the operator's `allow_private: true` admits a private
/// or loopback address, whoever wrote the base_url (the catalog or config.yaml).
fn staged_allow_private(entry: &str) -> Vec<bool> {
    let (cfg, plan) = configured_provider(None, entry);
    let staged = stage(&cfg, &plan, &allocated(&plan)).unwrap();
    assert!(!staged.rows.is_empty(), "the fixture plans targets");
    staged
        .rows
        .values()
        .map(|row| row.definition.allow_private)
        .collect()
}

#[test]
fn a_catalog_sourced_loopback_base_url_has_no_private_reach_without_consent() {
    assert!(staged_allow_private("{api_key: none}")
        .iter()
        .all(|reach| !reach));
}

#[test]
fn a_catalog_sourced_loopback_base_url_has_private_reach_with_allow_private() {
    assert!(staged_allow_private("{api_key: none, allow_private: true}")
        .iter()
        .all(|reach| *reach));
}

#[test]
fn an_operator_written_base_url_has_no_private_reach_without_allow_private() {
    assert!(
        staged_allow_private("{api_key: none, base_url: \"https://127.0.0.1/api\"}")
            .iter()
            .all(|reach| !reach),
        "writing a base_url in config.yaml is not consent to a private or loopback address"
    );
    assert!(
        staged_allow_private(
            "{api_key: none, base_url: \"https://127.0.0.1/api\", allow_private: true}"
        )
        .iter()
        .all(|reach| *reach),
        "the operator's allow_private: true is"
    );
}
