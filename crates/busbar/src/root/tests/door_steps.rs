// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The off-path half's configuration projection (kernel sections, provider numbers), and the
//! native fixture price binding other root tests share.

use busbar_contract::yaml::ValueExt;

pub(crate) async fn boot_fixture_prices(app: &busbar_kernel::state::App) {
    let store = app
        .governance
        .as_ref()
        .expect("native fixture governance")
        .core_store_handle()
        .expect("native fixture authority");
    if let Some(previous) = crate::root::kernel::ROOT_RATE_CARD.rate_card_store() {
        assert!(previous.is_bound_to(&store), "independent native deployments require separate fixture processes; never reuse another Store's price holder");
        return;
    }
    crate::root::kernel::ROOT_RATE_CARD
        .keep_in_store(store, busbar_kernel::door::op_id().counter())
        .expect("bind this deployment's actual native price Store");
    crate::root::kernel::ROOT_RATE_CARD
        .boot_in_store(None)
        .await
        .expect("confirm native opening prices before committing limits");
}

#[test]
fn the_limits_a_door_plane_is_handed_carry_the_operators_translate_cap() {
    let handed = |yaml: &str| {
        let deploy = busbar_kernel::config::deploy_from_yaml_str(
            yaml,
            &crate::root::boot::axis_test_grammar(),
        )
        .expect("a deployment");
        let cfg = busbar_kernel::config::resolve(&deploy, &Default::default()).expect("resolves");
        super::kernel_sections(&cfg).expect("projectable sections")["limits"]
            .at("request_body_max_bytes")
            .as_u64()
    };
    assert_eq!(
        handed("providers: {}\nlimits:\n  request_body_max_bytes: 131072\n"),
        Some(131_072)
    );
    assert_eq!(
        handed("providers: {}\n"),
        Some(busbar_contract::codec::TRANSLATE_BODY_MAX_BYTES_DEFAULT as u64)
    );
}

fn numeric_projection_config() -> busbar_kernel::config::RootCfg {
    crate::root::linked::register_stores();
    let def: busbar_kernel::config::ProviderDef =
        busbar_contract::yaml::from_str("protocol: dialect-a\nbase_url: http://127.0.0.1:9\n")
            .expect("provider");
    let defs = std::collections::HashMap::from([("p".to_string(), def)]);
    let deploy = busbar_kernel::config::deploy_from_yaml_str(
        "providers:\n  p:\n    api_key: {env: BUSBAR_TEST_KEY}\n",
        &crate::root::boot::axis_test_grammar(),
    )
    .expect("deployment");
    busbar_kernel::config::resolve(&deploy, &defs).expect("resolved configuration")
}

#[test]
fn kernel_sections_preserve_numeric_scalars_in_every_projected_section() {
    let mut cfg = numeric_projection_config();
    cfg.limits.request_body_max_bytes = usize::MAX;
    cfg.providers.get_mut("p").unwrap().table.insert("numbers".into(),
        serde_json::from_str(r#"{"unsigned":18446744073709551615,"signed":-9007199254740993,"nested":[0.1,null,1.2500,1e2]}"#).expect("exact JSON"));
    let sections = super::kernel_sections(&cfg).expect("projectable configuration");
    let expected: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str(&format!("request_body_max_bytes: {}", usize::MAX,))
            .expect("exact limits");
    assert_eq!(sections["limits"], expected);
    let numbers = sections[busbar_contract::plugin::Kind::Transport.root()]
        .at("p")
        .at("numbers");
    assert_eq!(numbers.at("unsigned").as_u64(), Some(u64::MAX));
    assert_eq!(numbers.at("signed").as_i64(), Some(-9_007_199_254_740_993));
    assert_eq!(numbers.at("nested").at(0).as_f64(), Some(0.1));
    assert!(numbers.at("nested").at(1).is_null());
    assert_eq!(numbers.at("nested").at(2).as_f64(), Some(1.25));
    assert_eq!(numbers.at("nested").at(3).as_f64(), Some(100.0));
}

#[test]
fn kernel_sections_refuse_unrepresentable_provider_numbers_before_application() {
    use busbar_kernel::appbuild::RootRules;
    for number in [
        "18446744073709551617",
        "-9223372036854775809",
        "0.1000000000000000000001",
        "9007199254740993.1",
        "1e400",
        "1e-400",
    ] {
        let mut cfg = numeric_projection_config();
        cfg.providers.get_mut("p").unwrap().table.insert(
            "numbers".into(),
            serde_json::from_str(&format!("[{{\"bad\":{number}}}]"))
                .expect("arbitrary precision JSON"),
        );
        let error = super::kernel_sections(&cfg).expect_err("must not round the provider value");
        assert!(error.contains("providers.p.numbers[0].bad"), "{error}");
        assert_eq!(
            super::Rules::default().check(&cfg),
            Err(error.clone()),
            "root validation refuses before config fetch, construction or persistence"
        );
        let projection = super::door_config(&cfg);
        let projection = projection
            .downcast_ref::<super::DoorConfig>()
            .expect("door projection");
        assert_eq!(projection.sections.as_ref().unwrap_err(), &error);
        assert_eq!(projection.listeners.as_ref().unwrap_err(), &error);
        assert_eq!(super::listener_needs(&cfg).unwrap_err(), error);
    }
}

#[test]
fn provider_decimal_projection_retains_declared_decimal_semantics() {
    for text in ["0.1", "1e2", "1.2500", "-0.0", "1e-300"] {
        let value = serde_json::from_str(text).expect("decimal JSON");
        let projected =
            super::provider_yaml(&value, "providers.p.decimal").expect("ordinary decimal");
        assert!(projected.is_number(), "{text}");
        assert_eq!(projected.as_f64(), value.as_f64(), "{text}");
        if text == "-0.0" {
            assert!(projected.as_f64().unwrap().is_sign_negative());
        }
    }
    for (text, integer) in [
        ("9007199254740993.0", 9_007_199_254_740_993),
        ("9.007199254740993e15", 9_007_199_254_740_993),
        ("18446744073709551615.0", u64::MAX),
        ("27.0", 27),
    ] {
        let value = serde_json::from_str(text).expect("integral decimal JSON");
        let projected =
            super::provider_yaml(&value, "providers.p.decimal").expect("exact integral decimal");
        assert_eq!(projected.as_u64(), Some(integer), "{text}");
    }
    let value = serde_json::from_str("-9223372036854775808.0").expect("signed integral decimal");
    assert_eq!(
        super::provider_yaml(&value, "providers.p.decimal")
            .unwrap()
            .as_i64(),
        Some(i64::MIN)
    );
}

/// The plane `llm` keeping its own members and groups in `block` (written under its own term, the
/// instance name here), resolved with its provider catalog: the configuration and that catalog.
fn plane_owned(
    block: &str,
) -> (
    busbar_kernel::config::RootCfg,
    busbar_kernel::plane_driver::provider_catalog::CatalogPlan,
) {
    use busbar_kernel::config::grammar::{Item, ItemKind, Standing};
    crate::root::linked::register_stores();
    let grammar =
        busbar_kernel::config::Grammar::new(Default::default(), Default::default(), Vec::new())
            .with_items(vec![Item {
                kind: ItemKind::Section,
                name: "llm".to_owned(),
                module: "stub-plane".to_owned(),
                image: "linked".to_owned(),
                standing: Standing::Counts,
            }]);
    let defs = busbar_kernel::config::providers::catalog_from_str(
        "p:\n  protocol: dialect-a\n  base_url: https://127.0.0.1:9/api\nq:\n  protocol: dialect-b\n  base_url: https://127.0.0.1:9/api\n",
        &grammar,
    )
    .expect("a def");
    let indented: String = block.lines().map(|line| format!("  {line}\n")).collect();
    let deploy = busbar_kernel::config::deploy_from_yaml_str(
        &format!("store: {{module: memory}}\nproviders:\n  p: {{api_key: none}}\n  q: {{api_key: none}}\nllm:\n{indented}"),
        &grammar,
    )
    .expect("parses");
    let mut resolved = busbar_kernel::config::resolve_with_provider_planes(
        &deploy,
        &defs,
        &[
            busbar_kernel::plane_driver::provider_catalog::ProviderPlane {
                instance: "llm".into(),
                image: "stub-plane".into(),
                protocols: ["dialect-a".to_owned(), "dialect-b".to_owned()].into(),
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
            },
        ],
    )
    .unwrap_or_else(|errors| panic!("{errors:?}"));
    let plan = resolved
        .catalogs
        .remove("llm")
        .expect("the plane's catalog");
    (resolved.config, plan)
}

/// The resolved target the plane is handed for its own member `member`, walked as itself.
fn own_target<'a>(
    plan: &'a busbar_kernel::plane_driver::provider_catalog::CatalogPlan,
    walk: &str,
    member: &str,
) -> &'a busbar_kernel::plane_driver::provider_catalog::ResolvedMember {
    let key = plan.select(walk).expect("the walk routes on its plane");
    let sep = busbar_kernel::governance::PLANE_LANE_SEP;
    plan.target(key, &format!("llm{sep}{member}"))
        .expect("its target")
}

#[test]
fn core_projects_no_models_or_pools_section_of_its_own() {
    // ROOT-TERM-CUT: models and pools are the plane's own block, handed to it as written; the
    // kernel-owned projection names neither, so it can never shadow a plane stating `pools`.
    let (cfg, _) = plane_owned("models:\n  m: {provider: p}\n");
    let sections = super::kernel_sections(&cfg).expect("projectable sections");
    // The llm plane's own words (its member key and its root term), spelled here by the test alone.
    for key in ["models", "pools"] {
        assert!(sections.get(key).is_none(), "core projected `{key}`");
    }
}

#[test]
fn a_planes_own_member_numbers_reach_its_targets_exactly() {
    let (_, plan) = plane_owned(&format!(
        "models:\n  over: {{provider: p, default_max_tokens: {}}}\n  plain: {{provider: p}}\n\
         pools:\n  all:\n    members: [{{model: over, context_max: {}}}, {{model: plain}}]\n",
        u32::MAX,
        usize::MAX,
    ));
    let over = own_target(&plan, "all", "over");
    assert_eq!(over.context_max, Some(usize::MAX));
    let param = |target: &busbar_kernel::plane_driver::provider_catalog::ResolvedMember,
                 name: &str| {
        target
            .params
            .iter()
            .find(|(key, _)| &**key == name)
            .map(|(_, value)| value.to_string())
    };
    assert_eq!(
        param(over, "default_max_tokens"),
        Some(u32::MAX.to_string())
    );
    let plain = own_target(&plan, "all", "plain");
    assert_eq!(plain.context_max, None);
    assert_eq!(param(plain, "default_max_tokens"), None);
}

#[test]
fn a_models_second_provider_entry_hands_its_protocol_to_the_plane() {
    let (_, plan) = plane_owned("models:\n  over:\n    provider: q\n  plain:\n    provider: p\n");
    assert_eq!(own_target(&plan, "over", "over").protocol, "dialect-b");
    assert_eq!(
        own_target(&plan, "plain", "plain").protocol,
        "dialect-a",
        "a model naming no protocol speaks its provider's"
    );
}

/// A pool member written as a mapping that names no entry (`{weight: 3}`, no `model`) refuses the load
/// under the member-set members code, naming the pool, the member's position and the keys a member
/// names its entry by: it never vanishes and leaves the pool a smaller one. The llm plane states
/// `model` as its member noun, so a `{model: m}` member is named.
#[test]
fn pool_member_map_without_a_name_is_refused() {
    let words = busbar_contract::member_set::MemberSetWords {
        set: "pool",
        sets: "pools",
        member: "model",
        members: "models",
    };
    busbar_kernel::test_hooks::member_sets::bind(&[
        busbar_kernel::test_hooks::member_sets::Described {
            key: "llm",
            fallback: true,
            root_term: "pools",
            words,
            scope_kinds: &["pool"],
            member_paths: &["/models/*"],
            member_set_paths: &["/*"],
        },
    ]);
    let read = |section: &str| {
        let value: busbar_contract::yaml::Value =
            busbar_contract::yaml::from_str(section).expect("the section parses");
        let declared = crate::root::plane_seats::DeclaredPaths {
            groups: vec!["/*".into()],
            upstreams: vec!["/models/*".into()],
            ..Default::default()
        };
        crate::root::plane_seats::section_groups(
            &std::collections::BTreeMap::from([("llm", value)]),
            &std::collections::BTreeMap::from([("llm".to_owned(), declared)]),
        )
    };
    let refused = read("models:\n  m: {}\np:\n  members: [{model: m}, {weight: 3}]\n")
        .expect_err("a member that names no entry refuses the load instead of vanishing");
    assert!(
        refused.starts_with("BUSBAR-3105: "),
        "refused under the member-set members code: {refused}"
    );
    assert!(
        refused.contains("/p: `members` 1: a model names no entry: write `name` or `model`"),
        "the refusal names the pool, the member and the plane's own member key: {refused}"
    );
    assert!(
        !refused.contains("`members` 0"),
        "`{{model: m}}` is named by the plane's own member noun: {refused}"
    );

    // The kernel's one reader holds the same: a mapping that names no entry is no member.
    let block: busbar_contract::yaml::Value =
        busbar_contract::yaml::from_str("p:\n  members: [{weight: 3}]\n")
            .expect("the block parses");
    let decl = busbar_kernel::config::member_sets::MemberSetDecl {
        instance: "llm",
        root_term: "pools",
        member_paths: &["/models/*"],
        set_paths: &["/*"],
        scope_kinds: &[],
        words,
        want_keys: &[],
    };
    let member = busbar_kernel::config::member_sets::read_sets(&block, &decl, &|_: &str| false)
        .expect_err("a member mapping with no name is refused");
    assert!(
        member.join("\n").starts_with("BUSBAR-3105: ")
            && member
                .join("\n")
                .contains("a model names no entry: write `name` or `model`"),
        "{member:?}"
    );

    let named = read("models:\n  m: {}\n  n: {}\np:\n  members: [{name: m}, {name: n}]\n")
        .expect("named members read");
    assert!(named["llm"].contains_key("p"), "the named pool is read");
}

/// The llm plane's settings schema, as much of it as says which member keys are the plane's own: a
/// model owns `upstream_model` (its far-end name), `default_max_tokens`, `reasoning` and
/// `prompt_caching`; a pool member owns `reasoning`.
const LLM_SETTINGS_SCHEMA: &str = r##"{"$defs":{"set":{"properties":{"members":{"items":{"properties":{"reasoning":{}}}}}}},"properties":{"models":{"additionalProperties":{"properties":{"upstream_model":{"x-busbar-role":"upstream-name"},"default_max_tokens":{},"reasoning":{},"prompt_caching":{}}}},"pools":{"additionalProperties":{"$ref":"#/$defs/set"}}},"additionalProperties":{"$ref":"#/$defs/set"}}"##;
