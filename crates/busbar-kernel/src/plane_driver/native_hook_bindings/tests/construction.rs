// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::config::{HookCfg, PolicyOnError, PromptAccess, RootCfg, UserAccess};
use busbar_plugin_sdk::kinds::hook::hook::{FB_WANTS_CONTENT, POINT_REWRITE, POINT_ROUTE};
use busbar_ports::hook::{HookCall, HookView};
use busbar_ports::CallCx;

struct Port {
    points: u32,
    facts: u64,
}
impl HookPort for Port {
    fn points(&self) -> u32 {
        self.points
    }
    fn facts(&self) -> u64 {
        self.facts
    }
    fn on<'a>(&'a self, _: CallCx, _: u32, _: &'a HookView<'a>) -> HookCall<'a> {
        panic!("assembly must not call or reopen a hook")
    }
}

fn definition() -> HookCfg {
    busbar_contract::json::parse_str(r#"{"kind":"gate","module":"image","timeout_ms":37,"prompt":"ro","user":"ro","priority":4,"on_error":"reject"}"#).unwrap()
}
fn opened(points: u32, facts: u64, words: &[&str]) -> OpenedHook {
    OpenedHook {
        port: Arc::new(Port { points, facts }),
        image: Arc::from("image"),
        words: words.iter().map(|s| Box::from(*s)).collect(),
        timeout: std::time::Duration::from_millis(89),
    }
}

/// `hooks.<name>.on_empty` defaults to `reject`: a hook that writes none binds as fail-closed.
#[test]
fn a_hook_that_writes_no_on_empty_binds_as_reject() {
    let bare: HookCfg =
        busbar_contract::json::parse_str(r#"{"kind":"gate","module":"image","timeout_ms":37}"#)
            .unwrap();
    assert!(bare.on_empty.is_none());
    let hooks = [("guard".into(), bare)].into_iter().collect();
    let ports = [(
        "guard".into(),
        opened(1 << POINT_ROUTE, FB_WANTS_CONTENT, &[]),
    )]
    .into_iter()
    .collect();
    let words = BTreeMap::new();
    let call = Calls {
        hooks: &hooks,
        opened: &ports,
        words: &words,
    }
    .named("guard", POINT_ROUTE)
    .unwrap();
    assert_eq!(call.on_empty, PolicyOnError::Reject);
}

#[test]
fn named_binding_preserves_the_opened_port_grants_and_error_policy() {
    let hooks = [("guard".into(), definition())].into_iter().collect();
    let ports = [(
        "guard".into(),
        opened(1 << POINT_ROUTE, FB_WANTS_CONTENT, &[]),
    )]
    .into_iter()
    .collect();
    let words = BTreeMap::new();
    let call = Calls {
        hooks: &hooks,
        opened: &ports,
        words: &words,
    }
    .named("guard", POINT_ROUTE)
    .unwrap();
    assert!(Arc::ptr_eq(&call.port, &ports["guard"].port));
    assert_eq!(&*call.name, "guard");
    assert_eq!(call.timeout.as_millis(), 37);
    assert_eq!(call.prompt, PromptAccess::Ro);
    assert_eq!(call.user, UserAccess::Ro);
    assert_eq!(call.on_error, PolicyOnError::Reject);
    assert_eq!(call.on_empty, PolicyOnError::Reject);
    assert!(call.strategy.is_none());
}

#[test]
fn every_named_call_obeys_its_own_settled_instance_timeout() {
    let mut guard = definition();
    guard.on_error = Some("fallback".into());
    let mut fallback = definition();
    fallback.timeout_ms = 101;
    let hooks = [("guard".into(), guard), ("fallback".into(), fallback)]
        .into_iter()
        .collect();
    let mut guard_port = opened(1 << POINT_ROUTE, 0, &[]);
    guard_port.timeout = std::time::Duration::from_millis(13);
    let mut fallback_port = opened(1 << POINT_ROUTE, 0, &[]);
    fallback_port.timeout = std::time::Duration::from_millis(19);
    let ports = [
        ("guard".into(), guard_port),
        ("fallback".into(), fallback_port),
    ]
    .into_iter()
    .collect();
    let call = Calls {
        hooks: &hooks,
        opened: &ports,
        words: &BTreeMap::new(),
    }
    .named("guard", POINT_ROUTE)
    .unwrap();
    assert_eq!(call.timeout.as_millis(), 13);
    assert_eq!(call.fallbacks[0].timeout.as_millis(), 19);
}

/// RED before §E (#459, DONE 4 upgrade break): a 1.5.5 hook declaring `candidate_breaker_state`
/// and `candidate_latency_p95_ms` (both valid `hooks.*.signals[]` values; 1.5.5 accepted p95 and
/// sent the breaker state) was refused at boot ("requests signal ... with no native encoding").
/// It binds, and its call carries both requested signals.
#[test]
fn a_hook_requesting_p95_and_breaker_signals_boots() {
    let guard: HookCfg = busbar_contract::json::parse_str(
        r#"{"kind":"gate","module":"image","timeout_ms":37,"on_error":"reject",
            "signals":["candidate_breaker_state","candidate_latency_p95_ms","candidate_error_rate"]}"#,
    )
    .unwrap();
    let hooks = [("guard".into(), guard)].into_iter().collect();
    let ports = [("guard".into(), opened(1 << POINT_ROUTE, 0, &[]))]
        .into_iter()
        .collect();
    let call = Calls {
        hooks: &hooks,
        opened: &ports,
        words: &BTreeMap::new(),
    }
    .named("guard", POINT_ROUTE)
    .expect("a 1.5.5 hook requesting the breaker state and the p95 binds");
    for signal in [
        crate::hooks::Signal::CandidateBreakerState,
        crate::hooks::Signal::CandidateLatencyP95Ms,
        crate::hooks::Signal::CandidateErrorRate,
    ] {
        assert!(call.signals.wants(signal), "{}", signal.name());
    }
}

#[test]
fn missing_port_and_missing_point_refuse_by_configured_name() {
    let hooks = [("guard".into(), definition())].into_iter().collect();
    let mut ports = BTreeMap::new();
    let words = BTreeMap::new();
    let failure = Calls {
        hooks: &hooks,
        opened: &ports,
        words: &words,
    }
    .named("guard", POINT_ROUTE)
    .err()
    .unwrap();
    assert!(
        failure.contains("guard") && failure.contains("opened"),
        "{failure}"
    );
    ports.insert(
        "guard".into(),
        opened(1 << POINT_REWRITE, FB_WANTS_CONTENT, &[]),
    );
    let failure = Calls {
        hooks: &hooks,
        opened: &ports,
        words: &words,
    }
    .named("guard", POINT_ROUTE)
    .err()
    .unwrap();
    assert!(
        failure.contains("guard") && failure.contains("point"),
        "{failure}"
    );
}

#[test]
fn fallbacks_preserve_every_deadline_grant_and_the_final_terminal() {
    let mut first = definition();
    first.on_error = Some("fallback".into());
    let mut fallback = definition();
    fallback.timeout_ms = 81;
    fallback.prompt = PromptAccess::No;
    fallback.on_error = Some("first".into());
    let hooks = [("guard".into(), first), ("fallback".into(), fallback)]
        .into_iter()
        .collect();
    let ports = ["guard", "fallback"]
        .into_iter()
        .map(|name| (name.into(), opened(1 << POINT_ROUTE, FB_WANTS_CONTENT, &[])))
        .collect();
    let words = BTreeMap::new();
    let call = Calls {
        hooks: &hooks,
        opened: &ports,
        words: &words,
    }
    .named("guard", POINT_ROUTE)
    .unwrap();
    assert_eq!(call.on_error, PolicyOnError::First);
    assert_eq!(call.fallbacks.len(), 1);
    assert_eq!(&*call.fallbacks[0].name, "fallback");
    assert_eq!(call.fallbacks[0].timeout.as_millis(), 81);
    assert_eq!(call.fallbacks[0].prompt, PromptAccess::No);
    assert!(call.fallbacks[0].fallbacks.is_empty());
}

#[test]
fn fallback_cycle_and_missing_fallback_refuse() {
    let mut guard = definition();
    guard.on_error = Some("guard".into());
    let mut hooks = [("guard".into(), guard)]
        .into_iter()
        .collect::<HookRegistry>();
    let ports = [("guard".into(), opened(1 << POINT_ROUTE, 0, &[]))]
        .into_iter()
        .collect();
    let words = BTreeMap::new();
    assert!(Calls {
        hooks: &hooks,
        opened: &ports,
        words: &words
    }
    .named("guard", POINT_ROUTE)
    .err()
    .unwrap()
    .contains("cycle"));
    hooks.get_mut("guard").unwrap().on_error = Some("absent".into());
    assert!(Calls {
        hooks: &hooks,
        opened: &ports,
        words: &words
    }
    .named("guard", POINT_ROUTE)
    .err()
    .unwrap()
    .contains("absent"));
}

#[test]
fn strategy_uses_admitted_word_and_refuses_ambiguous_unopened_images() {
    let hooks = HookRegistry::new();
    let ports = [("rank".into(), opened(1 << POINT_ROUTE, 0, &["rank"]))]
        .into_iter()
        .collect();
    let mut words = [("image".into(), vec![Box::from("rank")])]
        .into_iter()
        .collect::<BTreeMap<_, _>>();
    let call = Calls {
        hooks: &hooks,
        opened: &ports,
        words: &words,
    }
    .strategy("rank")
    .unwrap();
    assert_eq!(call.strategy.as_deref(), Some("rank"));
    assert_eq!(call.timeout.as_millis(), 89);
    assert_eq!(call.prompt, PromptAccess::No);
    assert_eq!(call.user, UserAccess::No);
    assert!(call.signals.wants(crate::hooks::Signal::CandidateRouteCost));
    words.insert("unopened-image".into(), vec![Box::from("rank")]);
    assert!(Calls {
        hooks: &hooks,
        opened: &ports,
        words: &words
    }
    .strategy("rank")
    .err()
    .unwrap()
    .contains("several"));
}

fn names(calls: &[Arc<Call>]) -> Vec<&str> {
    calls.iter().map(|c| c.name.as_ref()).collect()
}

fn fixture_tables(
    calls: &Calls<'_>,
    global: &[String],
    section: &[String],
    pool: Option<&crate::config::member_sets::MemberSetCfg>,
) -> Result<WalkTables, String> {
    let walks = pool
        .map(|config| WalkBinding::Registration {
            member_set: "fixture-pool".into(),
            config: config.clone(),
        })
        .into_iter()
        .collect();
    WalkPlan::new(global.to_vec(), section.to_vec(), walks)?.bind(
        calls.hooks,
        calls.opened,
        calls.words,
        None,
    )
}

impl WalkTables {
    fn select(
        &self,
        group: Option<&str>,
        tree: &BTreeMap<String, crate::config::groups::GroupCfg>,
        with_workers: bool,
    ) -> Chosen {
        self.select_scope(
            group,
            tree,
            if with_workers { "fixture-pool" } else { "" },
            "",
        )
        .unwrap()
    }
}

#[test]
fn scope_priority_and_group_selection_are_frozen_without_candidate_scope_guessing() {
    let mut hooks = HookRegistry::new();
    for (name, priority, group) in [
        ("global", 7, None),
        ("section", 3, None),
        ("pool", 3, Some("team")),
    ] {
        let mut hook = definition();
        hook.priority = priority;
        hook.groups = group.into_iter().map(str::to_owned).collect();
        hooks.insert(name.into(), hook);
    }
    let ports = hooks
        .keys()
        .map(|name| (name.clone(), opened(1 << POINT_ROUTE, 0, &[])))
        .collect();
    let words = BTreeMap::new();
    let pool = crate::config::member_sets::MemberSetCfg {
        gates: vec!["pool".into()],
        ..Default::default()
    };
    let tables = fixture_tables(
        &Calls {
            hooks: &hooks,
            opened: &ports,
            words: &words,
        },
        &["global".into()],
        &["section".into()],
        Some(&pool),
    )
    .unwrap();
    let tree = [(
        "child".into(),
        crate::config::groups::GroupCfg {
            parent: Some("team".into()),
            ..Default::default()
        },
    )]
    .into_iter()
    .collect();
    assert_eq!(
        names(&tables.select(Some("child"), &tree, true).gates),
        ["section", "pool", "global"]
    );
    assert_eq!(
        names(&tables.select(None, &tree, true).gates),
        ["section", "global"]
    );
    assert_eq!(
        names(&tables.select(Some("child"), &tree, false).gates),
        ["section", "global"]
    );
    // Configuration mutation belongs to the next generation, never this table.
    hooks.get_mut("global").unwrap().priority = 0;
    hooks.get_mut("pool").unwrap().groups = vec!["unrelated".into()];
    assert_eq!(
        names(&tables.select(Some("child"), &tree, true).gates),
        ["section", "pool", "global"]
    );
}

#[test]
fn rewrites_keep_scope_order_and_taps_keep_declared_phases() {
    use busbar_plugin_sdk::kinds::hook::hook::POINT_NOTIFY;
    let mut global = definition();
    global.prompt = PromptAccess::Rw;
    global.priority = 40;
    let mut pool_hook = definition();
    pool_hook.prompt = PromptAccess::Rw;
    pool_hook.priority = 0;
    let mut tap = definition();
    tap.kind = crate::config::HookKind::Tap;
    tap.phase = vec![crate::config::HookStage::Response];
    let hooks = [
        ("global".into(), global),
        ("pool".into(), pool_hook),
        ("tap".into(), tap),
    ]
    .into_iter()
    .collect::<HookRegistry>();
    let ports = hooks
        .keys()
        .map(|name| {
            (
                name.clone(),
                opened(
                    (1 << POINT_REWRITE) | (1 << POINT_NOTIFY),
                    FB_WANTS_CONTENT,
                    &[],
                ),
            )
        })
        .collect();
    let words = BTreeMap::new();
    let pool = crate::config::member_sets::MemberSetCfg {
        gates: vec!["pool".into()],
        ..Default::default()
    };
    let tables = fixture_tables(
        &Calls {
            hooks: &hooks,
            opened: &ports,
            words: &words,
        },
        &["global".into(), "tap".into()],
        &[],
        Some(&pool),
    )
    .unwrap();
    let picked = tables.select(None, &BTreeMap::new(), true);
    assert_eq!(names(&picked.rewrites), ["global", "pool"]);
    assert!(picked.gates.is_empty());
    assert!(picked.taps.request.is_empty());
    assert!(picked.taps.candidate.is_empty());
    assert!(picked.taps.routing.is_empty());
    assert_eq!(names(&picked.taps.response), ["tap"]);
}

#[test]
fn no_attachment_allocates_no_hook_stage_and_missing_name_does_not_disappear() {
    let hooks = HookRegistry::new();
    let ports = BTreeMap::new();
    let words = BTreeMap::new();
    let calls = Calls {
        hooks: &hooks,
        opened: &ports,
        words: &words,
    };
    let tables = fixture_tables(&calls, &[], &[], None).unwrap();
    assert!(!tables.active());
    assert!(!tables.enforcing());
    let failure = fixture_tables(&calls, &[], &["missing".into()], None)
        .err()
        .unwrap();
    assert!(failure.contains("missing"));
}

#[test]
fn rewrite_without_declared_prompt_and_missing_fallback_point_refuse() {
    let mut guard = definition();
    guard.prompt = PromptAccess::Rw;
    let mut hooks = [("guard".into(), guard)]
        .into_iter()
        .collect::<HookRegistry>();
    let mut ports = [("guard".into(), opened(1 << POINT_REWRITE, 0, &[]))]
        .into_iter()
        .collect();
    let words = BTreeMap::new();
    assert!(Calls {
        hooks: &hooks,
        opened: &ports,
        words: &words
    }
    .named("guard", POINT_REWRITE)
    .is_err());
    ports.insert(
        "guard".into(),
        opened(1 << POINT_REWRITE, FB_WANTS_CONTENT, &[]),
    );
    hooks.get_mut("guard").unwrap().on_error = Some("fallback".into());
    hooks.insert("fallback".into(), definition());
    ports.insert(
        "fallback".into(),
        opened(1 << POINT_ROUTE, FB_WANTS_CONTENT, &[]),
    );
    assert!(Calls {
        hooks: &hooks,
        opened: &ports,
        words: &words
    }
    .named("guard", POINT_REWRITE)
    .err()
    .unwrap()
    .contains("fallback"));
}

#[test]
fn fallback_group_scope_is_checked_without_replacing_its_final_terminal() {
    let mut guard = definition();
    guard.on_error = Some("fallback".into());
    let mut fallback = definition();
    fallback.groups = vec!["team".into()];
    let hooks = [("guard".into(), guard), ("fallback".into(), fallback)]
        .into_iter()
        .collect();
    let ports = ["guard", "fallback"]
        .into_iter()
        .map(|name| (name.into(), opened(1 << POINT_ROUTE, 0, &[])))
        .collect();
    let words = BTreeMap::new();
    let tables = fixture_tables(
        &Calls {
            hooks: &hooks,
            opened: &ports,
            words: &words,
        },
        &["guard".into()],
        &[],
        None,
    )
    .unwrap();
    let picked = tables.select(None, &BTreeMap::new(), false);
    assert_eq!(picked.gates[0].on_error, PolicyOnError::Reject);
    assert!(picked.gates[0].fallbacks.is_empty());
    assert_eq!(
        tables.select(Some("team"), &BTreeMap::new(), false).gates[0]
            .fallbacks
            .len(),
        1
    );
}

#[test]
fn configured_strategy_disambiguates_by_admitted_identity_and_default_does_not_override_explicit_base(
) {
    let mut hook = definition();
    hook.default = true;
    let hooks = [("rank".into(), hook)].into_iter().collect();
    let ports = [("rank".into(), opened(1 << POINT_ROUTE, 0, &["rank"]))]
        .into_iter()
        .collect();
    let words = [
        ("image".into(), vec![Box::from("rank")]),
        ("other-image".into(), vec![Box::from("rank")]),
    ]
    .into_iter()
    .collect();
    let calls = Calls {
        hooks: &hooks,
        opened: &ports,
        words: &words,
    };
    assert_eq!(
        calls.strategy("rank").unwrap().strategy.as_deref(),
        Some("rank")
    );
    let pool = crate::config::member_sets::MemberSetCfg::default();
    assert_eq!(
        fixture_tables(&calls, &[], &[], Some(&pool))
            .unwrap()
            .select(None, &BTreeMap::new(), true)
            .policy
            .unwrap()
            .strategy,
        None
    );
    let pool = crate::config::member_sets::MemberSetCfg {
        base_named: true,
        ..pool
    };
    assert!(fixture_tables(&calls, &[], &[], Some(&pool))
        .unwrap()
        .select(None, &BTreeMap::new(), true)
        .policy
        .is_none());
}

#[test]
fn implicit_strategy_plan_deduplicates_pool_and_fallback_words_before_any_open() {
    let mut guard = definition();
    guard.on_error = Some("rank".into());
    let hooks = [("guard".into(), guard)].into_iter().collect();
    let configured = [("guard".into(), "guard-image".into())]
        .into_iter()
        .collect();
    let words = [("rank-image".into(), vec![Box::from("rank")])]
        .into_iter()
        .collect();
    let pool = crate::config::member_sets::MemberSetCfg {
        policy: crate::config::MemberSetPolicy::Named("rank".into()),
        base_named: true,
        gates: vec!["guard".into()],
        ..Default::default()
    };
    let plan = implicit_strategies(
        &hooks,
        &["guard".into()],
        &[&pool, &pool],
        &configured,
        &words,
    )
    .unwrap();
    assert_eq!(
        plan,
        [("rank".into(), "rank-image".into())].into_iter().collect()
    );
}

#[test]
fn implicit_strategy_plan_checks_all_images_and_respects_named_instance_identity() {
    let pool = crate::config::member_sets::MemberSetCfg {
        policy: crate::config::MemberSetPolicy::Named("rank".into()),
        base_named: true,
        ..Default::default()
    };
    let words = [
        ("image-a".into(), vec![Box::from("rank")]),
        ("image-b".into(), vec![Box::from("rank")]),
    ]
    .into_iter()
    .collect();
    assert!(implicit_strategies(
        &HookRegistry::new(),
        &[],
        &[&pool],
        &BTreeMap::new(),
        &words
    )
    .unwrap_err()
    .contains("several"));
    let hooks = [("rank".into(), definition())].into_iter().collect();
    let configured = [("rank".into(), "image-b".into())].into_iter().collect();
    assert!(
        implicit_strategies(&hooks, &[], &[&pool], &configured, &words)
            .unwrap()
            .is_empty()
    );
    let wrong = [("rank".into(), "unrelated-image".into())]
        .into_iter()
        .collect();
    assert!(implicit_strategies(&hooks, &[], &[&pool], &wrong, &words)
        .unwrap_err()
        .contains("does not declare"));
}

#[test]
fn inherited_default_suppresses_unused_strategy_but_keeps_its_live_fallback() {
    let mut default = definition();
    default.default = true;
    default.on_error = Some("fallback-rank".into());
    let hooks = [("default".into(), default)].into_iter().collect();
    let configured = [("default".into(), "default-image".into())]
        .into_iter()
        .collect();
    let words = [("fallback-image".into(), vec![Box::from("fallback-rank")])]
        .into_iter()
        .collect();
    let mut pool = crate::config::member_sets::MemberSetCfg {
        policy: crate::config::MemberSetPolicy::Named("unused-unknown".into()),
        ..Default::default()
    };
    assert_eq!(
        implicit_strategies(&hooks, &[], &[&pool], &configured, &words).unwrap(),
        [("fallback-rank".into(), "fallback-image".into())]
            .into_iter()
            .collect()
    );
    pool.base_named = true;
    assert!(
        implicit_strategies(&hooks, &[], &[&pool], &configured, &words)
            .unwrap_err()
            .contains("unused-unknown")
    );
}

#[test]
fn typed_walk_tables_keep_named_pools_direct_models_and_registration_distinct() {
    let hooks = ["global", "fast", "slow", "registration"]
        .into_iter()
        .map(|name| (name.into(), definition()))
        .collect::<HookRegistry>();
    let ports = hooks
        .keys()
        .map(|name| (name.clone(), opened(1 << POINT_ROUTE, 0, &[])))
        .collect();
    let pool = |gate: &str| crate::config::member_sets::MemberSetCfg {
        gates: vec![gate.into()],
        ..Default::default()
    };
    let plan = WalkPlan::new(
        vec!["global".into()],
        Vec::new(),
        vec![
            WalkBinding::NamedMemberSet {
                name: "shared".into(),
                config: pool("fast"),
            },
            WalkBinding::NamedMemberSet {
                name: "other".into(),
                config: pool("slow"),
            },
            WalkBinding::DirectMember {
                name: "shared".into(),
            },
            WalkBinding::Registration {
                member_set: "shared".into(),
                config: pool("registration"),
            },
        ],
    )
    .unwrap();
    let tables = plan.bind(&hooks, &ports, &BTreeMap::new(), None).unwrap();
    let groups = BTreeMap::new();
    for (pool, container, expected) in [
        ("shared", "shared", vec!["global", "fast"]),
        ("other", "other", vec!["global", "slow"]),
        ("", "shared", vec!["global"]),
        ("shared", "", vec!["global", "registration"]),
        ("", "", vec!["global"]),
    ] {
        let chosen = tables.select_scope(None, &groups, pool, container).unwrap();
        assert_eq!(names(&chosen.gates), expected);
    }
    for (pool, container) in [("shared", "other"), ("foreign", "foreign"), ("", "missing")] {
        assert!(tables.select_scope(None, &groups, pool, container).is_err());
    }
}

#[test]
fn direct_model_plan_never_inherits_default_pool_strategy_or_its_fallback_open() {
    let mut default = definition();
    default.default = true;
    default.on_error = Some("missing-strategy".into());
    let hooks = [("default".into(), default)].into_iter().collect();
    let configured = [("default".into(), "image".into())].into_iter().collect();
    let plan = WalkPlan::new(
        Vec::new(),
        Vec::new(),
        vec![WalkBinding::DirectMember {
            name: "model".into(),
        }],
    )
    .unwrap();
    assert!(plan
        .implicit_strategies(&hooks, &configured, &BTreeMap::new())
        .unwrap()
        .is_empty());
    let tables = plan
        .bind(&hooks, &BTreeMap::new(), &BTreeMap::new(), None)
        .unwrap();
    assert!(!tables.active());
    assert!(!tables.enforcing());
    assert!(tables
        .select_scope(None, &BTreeMap::new(), "", "model")
        .unwrap()
        .policy
        .is_none());
}

#[test]
fn pool_only_enforcement_and_ports_stay_in_their_instance_generation() {
    let hooks = [("guard".into(), definition())].into_iter().collect();
    let plan = WalkPlan::new(
        Vec::new(),
        Vec::new(),
        vec![WalkBinding::NamedMemberSet {
            name: "pool".into(),
            config: crate::config::member_sets::MemberSetCfg {
                gates: vec!["guard".into()],
                ..Default::default()
            },
        }],
    )
    .unwrap();
    let mut first = [("guard".into(), opened(1 << POINT_ROUTE, 0, &[]))]
        .into_iter()
        .collect::<BTreeMap<_, _>>();
    let old_port = first["guard"].port.clone();
    let old = plan.bind(&hooks, &first, &BTreeMap::new(), None).unwrap();
    first.insert("guard".into(), opened(1 << POINT_ROUTE, 0, &[]));
    let replacement = plan.bind(&hooks, &first, &BTreeMap::new(), None).unwrap();
    assert!(old.active() && old.enforcing());
    assert!(old
        .select_scope(None, &BTreeMap::new(), "", "")
        .unwrap()
        .gates
        .is_empty());
    let prior = old
        .select_scope(None, &BTreeMap::new(), "pool", "pool")
        .unwrap();
    let next = replacement
        .select_scope(None, &BTreeMap::new(), "pool", "pool")
        .unwrap();
    assert!(Arc::ptr_eq(&prior.gates[0].port, &old_port));
    assert!(Arc::ptr_eq(&next.gates[0].port, &first["guard"].port));
    assert!(!Arc::ptr_eq(&prior.gates[0].port, &next.gates[0].port));
}

#[test]
fn typed_walk_plan_refuses_duplicate_or_empty_authority() {
    for walks in [
        vec![WalkBinding::DirectMember {
            name: String::new(),
        }],
        vec![WalkBinding::NamedMemberSet {
            name: String::new(),
            config: Default::default(),
        }],
        vec![WalkBinding::Registration {
            member_set: String::new(),
            config: Default::default(),
        }],
        vec![
            WalkBinding::DirectMember {
                name: "model".into(),
            },
            WalkBinding::DirectMember {
                name: "model".into(),
            },
        ],
    ] {
        assert!(WalkPlan::new(Vec::new(), Vec::new(), walks).is_err());
    }
}

#[test]
fn one_frozen_plan_opens_and_selects_each_pools_own_strategy_port() {
    let plan = WalkPlan::new(
        Vec::new(),
        Vec::new(),
        ["fast", "slow"]
            .into_iter()
            .map(|name| WalkBinding::NamedMemberSet {
                name: name.into(),
                config: crate::config::member_sets::MemberSetCfg {
                    policy: crate::config::MemberSetPolicy::Named(name.into()),
                    base_named: true,
                    ..Default::default()
                },
            })
            .collect(),
    )
    .unwrap();
    let hooks = HookRegistry::new();
    let words = ["fast", "slow"]
        .into_iter()
        .map(|name| (name.into(), vec![Box::from(name)]))
        .collect();
    let planned = plan
        .implicit_strategies(&hooks, &BTreeMap::new(), &words)
        .unwrap();
    assert_eq!(
        planned,
        [
            ("fast".into(), "fast".into()),
            ("slow".into(), "slow".into())
        ]
        .into_iter()
        .collect()
    );
    let ports = planned
        .iter()
        .map(|(name, image)| {
            let mut port = opened(1 << POINT_ROUTE, 0, &[name]);
            port.image = Arc::from(image.as_str());
            (name.clone(), port)
        })
        .collect::<BTreeMap<_, _>>();
    let tables = plan.bind(&hooks, &ports, &words, None).unwrap();
    for name in ["fast", "slow"] {
        let policy = tables
            .select_scope(None, &BTreeMap::new(), name, name)
            .unwrap()
            .policy
            .unwrap();
        assert_eq!(policy.strategy.as_deref(), Some(name));
        assert!(Arc::ptr_eq(&policy.port, &ports[name].port));
    }
    assert!(tables
        .select_scope(None, &BTreeMap::new(), "", "")
        .unwrap()
        .policy
        .is_none());
}

fn captured_config() -> RootCfg {
    let deploy = crate::config::deploy_from_yaml_str(
        "store: { module: memory }\n",
        &crate::config::Grammar::empty(),
    )
    .unwrap();
    let mut cfg = crate::config::resolve(&deploy, &Default::default()).unwrap();
    let mut hook = definition();
    hook.groups = vec!["team".into()];
    cfg.hooks.insert("guard".into(), hook);
    cfg.groups.insert(
        "child".into(),
        crate::config::groups::GroupCfg {
            parent: Some("team".into()),
            ..Default::default()
        },
    );
    cfg
}

/// The seat's own provider catalog with its pool named like the seat (gate `guard`): what the
/// seat's registration walk takes its pool configuration from (ROOT-TERM-CUT: a plane's pools are
/// its own).
fn registration_catalog() -> crate::plane_driver::provider_catalog::CatalogPlan {
    use crate::plane_driver::provider_catalog::{CatalogMemberSet, CatalogPlan, RouteKind};
    CatalogPlan {
        instance: "seat".into(),
        image: "plane-image".into(),
        words: busbar_contract::member_set::MemberSetWords::CORE,
        member_sets: BTreeMap::from([(
            "walk:pool:seat".to_owned(),
            CatalogMemberSet {
                kind: RouteKind::NamedMemberSet("seat".into()),
                config: crate::config::member_sets::MemberSetCfg {
                    gates: vec!["guard".into()],
                    ..Default::default()
                },
            },
        )]),
        selectors: BTreeMap::new(),
        targets: BTreeMap::new(),
    }
}

#[tokio::test]
async fn owned_capture_survives_consumed_config_and_binds_only_late_candidate_services() {
    fn transferable<T: Send>(value: T) -> T {
        value
    }
    let mut cfg = captured_config();
    let mut catalog = registration_catalog();
    let inputs = transferable(
        Inputs::capture_walking(&cfg, "seat".into(), Some("seat".into()), Some(&catalog)).unwrap(),
    );
    cfg.hooks.get_mut("guard").unwrap().on_error = Some("first".into());
    // The seat catalog's pool the registration walk read is consumed too: the capture keeps its copy.
    for pool in catalog.member_sets.values_mut() {
        pool.config.gates.clear();
    }
    drop(catalog);
    cfg.groups.get_mut("child").unwrap().parent = None;
    drop(cfg);
    let governance = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let cost = Arc::new(CostBasis::resolve_parts(None, 0, &BTreeMap::new()));
    let amendments = Arc::new(NodeAmendments::new());
    let ports = [("guard".into(), opened(1 << POINT_ROUTE, 0, &[]))]
        .into_iter()
        .collect::<BTreeMap<_, _>>();
    let bound = inputs
        .bind(
            vec![17],
            &ports,
            &BTreeMap::new(),
            governance.clone(),
            cost.clone(),
            amendments.clone(),
        )
        .unwrap();
    // What a request of group `child` on the seat's pool walk selects: the selection frozen at bind.
    let picked = bound
        .selections
        .scope("seat", "")
        .unwrap()
        .of(Some("child"));
    assert_eq!(names(&picked.gates), ["guard"]);
    assert_eq!(picked.gates[0].on_error, PolicyOnError::Reject);
    assert!(Arc::ptr_eq(&picked.gates[0].port, &ports["guard"].port));
    assert!(Arc::ptr_eq(&bound.governance, &governance));
    assert!(Arc::ptr_eq(&bound.cost, &cost));
    assert!(Arc::ptr_eq(&bound.amendments, &amendments));
    assert!(bound.active(17));
    assert!(!bound.active(18));
    for routes in [vec![], vec![17, 17]] {
        assert!(inputs
            .bind(
                routes,
                &ports,
                &BTreeMap::new(),
                governance.clone(),
                cost.clone(),
                amendments.clone()
            )
            .is_err());
    }
}

#[test]
fn owned_capture_preserves_nonempty_seat_and_pool_refusal() {
    let cfg = captured_config();
    assert!(Inputs::capture(&cfg, String::new(), Some("seat".into())).is_err());
    assert!(Inputs::capture(&cfg, "seat".into(), Some(String::new())).is_err());
}

/// One seat's provider catalog: the pool `e2e` (its own gate `own`) and the direct model `model`,
/// each under an internal walk key distinct from its operator name, as the egress walks them.
fn seat_catalog(instance: &str) -> crate::plane_driver::provider_catalog::CatalogPlan {
    use crate::plane_driver::provider_catalog::{CatalogMemberSet, CatalogPlan, RouteKind};
    CatalogPlan {
        instance: instance.into(),
        image: "plane-image".into(),
        words: busbar_contract::member_set::MemberSetWords::CORE,
        member_sets: BTreeMap::from([
            (
                "walk:pool:e2e".to_owned(),
                CatalogMemberSet {
                    kind: RouteKind::NamedMemberSet("e2e".into()),
                    config: crate::config::member_sets::MemberSetCfg {
                        gates: vec!["own".into()],
                        ..Default::default()
                    },
                },
            ),
            (
                "walk:model:model".to_owned(),
                CatalogMemberSet {
                    kind: RouteKind::DirectMember("model".into()),
                    config: Default::default(),
                },
            ),
        ]),
        selectors: BTreeMap::new(),
        targets: BTreeMap::new(),
    }
}

#[tokio::test]
async fn each_catalog_walk_selects_its_own_pool_gates_and_an_unwalked_pool_refuses() {
    let deploy = crate::config::deploy_from_yaml_str(
        "store: { module: memory }\n",
        &crate::config::Grammar::empty(),
    )
    .unwrap();
    let mut cfg = crate::config::resolve(&deploy, &Default::default()).unwrap();
    for name in ["global", "own"] {
        cfg.hooks.insert(name.into(), definition());
    }
    cfg.global_hooks = vec!["global".into()];
    let catalog = seat_catalog("seat");
    assert!(
        Inputs::capture_walking(&cfg, "seat".into(), None, Some(&seat_catalog("other"))).is_err(),
        "a seat bound over another plane's catalog"
    );
    let inputs =
        Inputs::capture_walking(&cfg, "seat".into(), Some("seat".into()), Some(&catalog)).unwrap();
    assert!(
        inputs.walks_member_set("e2e"),
        "the catalog pool runs its own hooks"
    );
    assert!(
        inputs.walks_member_set("seat"),
        "the registration pool runs its own hooks"
    );
    assert!(
        !inputs.walks_member_set("model"),
        "a direct model is no pool"
    );
    assert!(!inputs.walks_member_set("foreign"));
    let governance = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let ports = ["global", "own"]
        .into_iter()
        .map(|name| (name.to_owned(), opened(1 << POINT_ROUTE, 0, &[])))
        .collect::<BTreeMap<_, _>>();
    let bound = inputs
        .bind(
            vec![17],
            &ports,
            &BTreeMap::new(),
            governance,
            Arc::new(CostBasis::resolve_parts(None, 0, &BTreeMap::new())),
            Arc::new(NodeAmendments::new()),
        )
        .unwrap();
    let select = |pool: &str| {
        bound.select(&Selection {
            route: 17,
            member_set: pool,
            container: "",
            protocol: "alpha",
            principal: None,
            key: None,
            request_id: 1,
            now_s: 0,
        })
    };
    // Each walk, under the key its far end reports, finds its own pool's gates beside the global.
    let pooled = select("walk:pool:e2e").ok().unwrap();
    assert_eq!(names(&pooled.gates), ["global", "own"]);
    let direct = select("walk:model:model").ok().unwrap();
    assert_eq!(names(&direct.gates), ["global"]);
    assert!(direct.policy.is_none());
    assert_eq!(names(&select("").ok().unwrap().gates), ["global"]);
    // A pool no frozen walk holds refuses (fail closed): never the unscoped selection, which
    // would skip that pool's own gates. The operator name is not the walk the egress runs.
    for unwalked in ["e2e", "foreign", "walk:pool:other"] {
        assert!(select(unwalked).is_err(), "{unwalked} was selected");
    }
    let counters = pooled.counters.unwrap();
    assert_eq!(
        &*counters.member_set, "e2e",
        "a walk's counters carry its operator name"
    );
}

/// DES-plane-rq C1 (PRD-5): a `prompt: rw` hook that names no `on_error` fails closed; every other grant keeps
/// `nothing`, and an explicit `on_error` always wins.
#[test]
fn a_prompt_rw_hook_without_on_error_fails_closed() {
    let words = BTreeMap::new();
    for (prompt, on_error, point, expected) in [
        ("rw", None, POINT_REWRITE, PolicyOnError::Reject),
        (
            "rw",
            Some("nothing"),
            POINT_REWRITE,
            PolicyOnError::Weighted,
        ),
        ("ro", None, POINT_ROUTE, PolicyOnError::Weighted),
        ("no", None, POINT_ROUTE, PolicyOnError::Weighted),
    ] {
        let on_error = on_error.map_or(String::new(), |word| format!(r#","on_error":"{word}""#));
        let hook: HookCfg = busbar_contract::json::parse_str(&format!(
            r#"{{"kind":"gate","module":"image","prompt":"{prompt}"{on_error}}}"#
        ))
        .unwrap();
        let hooks = [("guard".into(), hook)].into_iter().collect();
        let ports = [("guard".into(), opened(1 << point, FB_WANTS_CONTENT, &[]))]
            .into_iter()
            .collect();
        let call = Calls {
            hooks: &hooks,
            opened: &ports,
            words: &words,
        }
        .named("guard", point)
        .unwrap();
        assert_eq!(call.on_error, expected, "prompt: {prompt}{on_error}");
    }
}

/// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md section 4): an output gate attached where no plane states
/// its output is refused when the tables are bound, naming the hook, at every attach point. It is
/// never bound as a request-stage gate, so it can never be silently inert or screen the wrong side.
#[test]
fn an_output_gate_attached_where_no_plane_states_output_is_refused() {
    let screen: HookCfg = busbar_contract::json::parse_str(
        r#"{"kind":"gate","module":"image","phase":["output"],"prompt":"ro","timeout_ms":250}"#,
    )
    .expect("`output` is a hook stage word");
    let hooks = [("screen".into(), screen)]
        .into_iter()
        .collect::<HookRegistry>();
    let ports = hooks
        .keys()
        .map(|name| {
            (
                name.clone(),
                opened(1 << POINT_ROUTE, FB_WANTS_CONTENT, &[]),
            )
        })
        .collect();
    let words = BTreeMap::new();
    let calls = Calls {
        hooks: &hooks,
        opened: &ports,
        words: &words,
    };
    let pool = crate::config::member_sets::MemberSetCfg {
        gates: vec!["screen".into()],
        ..Default::default()
    };
    for (global, section, pool) in [
        (vec!["screen".into()], vec![], None),
        (vec![], vec!["screen".into()], None),
        (vec![], vec![], Some(&pool)),
    ] {
        let refused = fixture_tables(&calls, &global, &section, pool)
            .err()
            .expect("an output gate no plane serves is refused");
        assert!(refused.contains("`screen` is an output gate"), "{refused}");
    }
}

/// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md sections 4, 5): where the seat's plane states its output document
/// (D_OUTPUT_CONTENT_TYPE) an output gate binds at every attach point as the selection's `output`, never as a
/// request-stage gate, and the tables then ask the plane for its output (RQ_OUTPUT). Without an output gate the
/// tables screen nothing and every selection's `output` is empty: nothing is held, today's path.
#[test]
fn an_output_gate_binds_where_the_plane_states_output_and_costs_nothing_elsewhere() {
    let screen: HookCfg = busbar_contract::json::parse_str(
        r#"{"kind":"gate","module":"image","phase":["output"],"prompt":"ro","timeout_ms":250}"#,
    )
    .expect("`output` is a hook stage word");
    let guard: HookCfg = busbar_contract::json::parse_str(r#"{"kind":"gate","module":"image"}"#)
        .expect("a request gate");
    let hooks = [("screen".into(), screen), ("guard".into(), guard)]
        .into_iter()
        .collect::<HookRegistry>();
    let ports = hooks
        .keys()
        .map(|name| {
            (
                name.clone(),
                opened(1 << POINT_ROUTE, FB_WANTS_CONTENT, &[]),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let words = BTreeMap::new();
    let pool = crate::config::member_sets::MemberSetCfg {
        gates: vec!["screen".into()],
        ..Default::default()
    };
    let bind =
        |global: Vec<String>, pool: Option<&crate::config::member_sets::MemberSetCfg>, output| {
            let walks = pool
                .map(|config| WalkBinding::Registration {
                    member_set: "fixture-pool".into(),
                    config: config.clone(),
                })
                .into_iter()
                .collect();
            WalkPlan::new(global, vec!["guard".into()], walks)
                .unwrap()
                .bind(&hooks, &ports, &words, output)
        };
    let groups = BTreeMap::new();
    for (global, pool, scope) in [
        (vec!["screen".into()], None, ""),
        (vec![], Some(&pool), "fixture-pool"),
    ] {
        let tables = bind(global, pool, Some("chat1.out")).expect("the plane states its output");
        assert!(
            tables.screening,
            "an output gate asks the plane for its output"
        );
        let chosen = tables.select_scope(None, &groups, scope, "").unwrap();
        assert_eq!(names(&chosen.output), ["screen"]);
        assert_eq!(names(&chosen.gates), ["guard"], "never a request gate");
    }
    // Zero cost: no output gate, whether or not the plane states its output.
    for output in [None, Some("chat1.out")] {
        let tables = bind(vec![], None, output).unwrap();
        assert!(!tables.screening, "nothing asks the plane for its output");
        let chosen = tables.select_scope(None, &groups, "", "").unwrap();
        assert!(chosen.output.is_empty(), "nothing is held");
        assert_eq!(names(&chosen.gates), ["guard"]);
    }
}

/// 1.6.0: a strategy word (`strategy: cheapest`, `hooks: [cheapest]`) is granted the candidate
/// route-cost signal, so it can rank by card price; a gate hook is not granted it by that word.
#[test]
fn a_strategy_word_is_granted_the_candidate_route_cost_signal() {
    let hooks = [("rank".into(), definition())].into_iter().collect();
    let ports = [("rank".into(), opened(1 << POINT_ROUTE, 0, &["rank"]))]
        .into_iter()
        .collect();
    let words = [("image".into(), vec![Box::from("rank")])]
        .into_iter()
        .collect();
    let calls = Calls {
        hooks: &hooks,
        opened: &ports,
        words: &words,
    };
    let call = calls.strategy("rank").unwrap();
    assert!(call
        .signals
        .wants(busbar_contract::signal::Signal::CandidateRouteCost));
    assert_eq!(call.strategy.as_deref(), Some("rank"));
}

/// HOOKS-ATTACH (MAIN rulings 9 Dec 2026; CHANGELOG 1.6.0 `tools.<server>.hooks`,
/// `agents.<agent>.hooks`): plane instance `xyz`, written under its root term `rk`, whose describe
/// puts its registrations at `/<key>/*` (as MCP's `servers` and A2A's `agents`), read and judged as
/// the boot reads it. `guard` is the global gate; `fs` and `odd` are gates a registration may name.
fn nested_seat_config(key: &str, registrations: &str) -> RootCfg {
    use crate::config::grammar::{Item, ItemKind, Standing};
    let grammar = crate::config::Grammar::new(Default::default(), Default::default(), Vec::new())
        .with_items(vec![Item {
            kind: ItemKind::Section,
            name: "xyz".to_owned(),
            module: "plane-xyz".to_owned(),
            image: "linked".to_owned(),
            standing: Standing::Counts,
        }])
        .with_section_keys([("rk".to_owned(), "xyz".to_owned())])
        .with_registration_paths([("xyz".to_owned(), vec![format!("/{key}/*")])]);
    let deploy = crate::config::deploy_from_yaml_str(
        &format!("rk:\n  hooks: []\n  {key}:\n{registrations}providers: {{}}\n"),
        &grammar,
    )
    .expect("registrations that attach hooks load");
    let base = crate::config::deploy_from_yaml_str(
        "store: { module: memory }\n",
        &crate::config::Grammar::empty(),
    )
    .unwrap();
    let mut cfg = crate::config::resolve(&base, &Default::default()).unwrap();
    cfg.min3 = crate::config::min3::parse_min3(&deploy).expect("the plane's keys are read");
    for name in ["guard", "fs", "odd"] {
        cfg.hooks.insert(name.into(), definition());
    }
    cfg.global_hooks = vec!["guard".into()];
    cfg
}

/// The seat `xyz` of `inputs`, bound over route 17 with every hook of [`nested_seat_config`] opened.
async fn bind_nested(inputs: &Inputs) -> Result<Bindings, String> {
    let governance = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let ports = ["guard", "fs", "odd"]
        .into_iter()
        .map(|name| (name.to_owned(), opened(1 << POINT_ROUTE, 0, &[])))
        .collect::<BTreeMap<_, _>>();
    inputs.bind(
        vec![17],
        &ports,
        &BTreeMap::new(),
        governance,
        Arc::new(CostBasis::resolve_parts(None, 0, &BTreeMap::new())),
        Arc::new(NodeAmendments::new()),
    )
}

/// The gates a call on route 17 runs in (`member_set`, `container`), or its refusal.
fn gates_in(bound: &Bindings, member_set: &str, container: &str) -> Result<Vec<String>, String> {
    bound
        .select(&Selection {
            route: 17,
            member_set,
            container,
            protocol: "alpha",
            principal: None,
            key: None,
            request_id: 1,
            now_s: 0,
        })
        .map(|selected| {
            names(&selected.gates)
                .into_iter()
                .map(str::to_owned)
                .collect()
        })
        .map_err(str::to_owned)
}

const A_FS_B_NONE: &str = "    a: { target: \"https://a.example\", hooks: [fs] }\n    \
                           b: { target: \"https://b.example\" }\n";

/// A server's (an agent's) own nested `hooks:` list attaches after the global gate for a call routed
/// to it, and for no other. A call on the registration walk naming no registration, or naming one
/// the seat does not hold, is refused: never given the walk's table without the list.
#[tokio::test]
async fn a_registrations_own_nested_hooks_attach_for_calls_routed_to_it_and_fail_closed() {
    for key in ["servers", "agents"] {
        let cfg = nested_seat_config(key, A_FS_B_NONE);
        let inputs = Inputs::capture_walking(&cfg, "xyz".into(), Some("xyz".into()), None)
            .unwrap_or_else(|why| panic!("{key}: the seat captures: {why}"));
        let bound = bind_nested(&inputs)
            .await
            .unwrap_or_else(|why| panic!("{key}: the seat binds: {why}"));
        assert_eq!(
            gates_in(&bound, "xyz", "a"),
            Ok(vec!["guard".to_owned(), "fs".to_owned()]),
            "{key}: a call routed to `a` runs the global gate, then a's own list"
        );
        assert_eq!(
            gates_in(&bound, "xyz", "b"),
            Ok(vec!["guard".to_owned()]),
            "{key}: `b` attaches no list of its own"
        );
        assert!(
            gates_in(&bound, "xyz", "").is_err(),
            "{key}: a call naming no registration is refused"
        );
        assert!(
            gates_in(&bound, "xyz", "zed").is_err(),
            "{key}: a registration the seat does not hold is refused"
        );
    }
}

/// A registration's own list that no walk of the seat routes a call to would never run: the seat
/// is refused, never bound with the list inert.
#[tokio::test]
async fn a_registrations_own_list_with_no_walk_to_attach_to_is_refused() {
    let cfg = nested_seat_config("servers", A_FS_B_NONE);
    let inputs = Inputs::capture_walking(&cfg, "xyz".into(), None, None)
        .unwrap_or_else(|why| panic!("the seat captures: {why}"));
    assert!(
        bind_nested(&inputs).await.is_err(),
        "a list no walk attaches is refused"
    );
}

/// XC-F10: a member set's hooks are decided before its walk picks the member that serves the
/// call, so a set whose members attach differing own lists is refused when the seat is captured
/// (the boot or the apply), with BUSBAR-3112 naming the set and the two members.
#[test]
fn a_member_set_whose_members_attach_differing_lists_is_refused_at_capture() {
    use crate::plane_driver::provider_catalog::{CatalogMemberSet, CatalogPlan, RouteKind};
    let cfg = nested_seat_config(
        "servers",
        "    a: { target: \"https://a.example\", hooks: [fs] }\n    \
         b: { target: \"https://b.example\", hooks: [odd] }\n    \
         c: { target: \"https://c.example\", hooks: [fs] }\n",
    );
    let pool = |members: &[&str]| CatalogPlan {
        instance: "xyz".into(),
        image: "plane-image".into(),
        words: busbar_contract::member_set::MemberSetWords::CORE,
        member_sets: BTreeMap::from([(
            "walk:pool:twins".to_owned(),
            CatalogMemberSet {
                kind: RouteKind::NamedMemberSet("twins".into()),
                config: crate::config::member_sets::MemberSetCfg {
                    members: members
                        .iter()
                        .map(|name| crate::config::member_sets::MemberRef::named(*name))
                        .collect(),
                    ..Default::default()
                },
            },
        )]),
        selectors: BTreeMap::new(),
        targets: BTreeMap::new(),
    };
    let refused = Inputs::capture_walking(
        &cfg,
        "xyz".into(),
        Some("xyz".into()),
        Some(&pool(&["a", "b"])),
    )
    .err()
    .unwrap_or_default();
    assert!(
        refused.contains("BUSBAR-3112")
            && refused.contains("twins")
            && refused.contains("`a`")
            && refused.contains("`b`"),
        "a set whose members attach differing lists is refused, naming them: {refused:?}"
    );
    assert!(
        Inputs::capture_walking(
            &cfg,
            "xyz".into(),
            Some("xyz".into()),
            Some(&pool(&["a", "c"]))
        )
        .is_ok(),
        "twins attaching the same list are one set"
    );
}

/// XC-F10 (MAIN ruling 3): a section pool (`tools.pools`, `agents.pools`) is walked under its own
/// name; a call on it runs the global gate and the one list its members share, whether it names
/// no member, the pool (W_MEMBER) or the member it pins (W_UPSTREAM, offered first by the pool
/// walk), and is refused naming a registration outside the pool. A pool whose members, or the
/// members of the pool it falls back to, attach differing lists is refused (BUSBAR-3112).
#[tokio::test]
async fn a_section_pool_runs_its_members_one_list_and_one_whose_lists_differ_is_refused() {
    let cfg = nested_seat_config(
        "servers",
        "    a: { target: \"https://a.example\", hooks: [fs] }\n    \
         b: { target: \"https://b.example\", hooks: [fs] }\n    \
         c: { target: \"https://c.example\", hooks: [odd] }\n",
    );
    let capture = || {
        Inputs::capture_walking(&cfg, "xyz".into(), Some("xyz".into()), None)
            .unwrap_or_else(|why| panic!("the seat captures: {why}"))
    };
    let twins = ["a".to_owned(), "b".to_owned()];
    let mut inputs = capture();
    inputs
        .walk_section_member_sets([("twins", &twins[..], None)])
        .expect("twins attaching one list are a pool");
    let bound = bind_nested(&inputs).await.expect("the seat binds");
    let shared = Ok(vec!["guard".to_owned(), "fs".to_owned()]);
    for container in ["", "twins", "a", "b"] {
        assert_eq!(
            gates_in(&bound, "twins", container),
            shared,
            "a call on the pool naming {container:?}"
        );
    }
    assert!(
        gates_in(&bound, "twins", "c").is_err(),
        "a registration outside the pool is refused on its walk"
    );
    assert_eq!(
        gates_in(&bound, "xyz", "c"),
        Ok(vec!["guard".to_owned(), "odd".to_owned()]),
        "the registration walk still runs each registration's own list"
    );

    let mixed = ["a".to_owned(), "c".to_owned()];
    let refused = capture()
        .walk_section_member_sets([("mixed", &mixed[..], None)])
        .expect_err("a pool whose members attach differing lists is refused");
    assert!(
        refused.contains("BUSBAR-3112") && refused.contains("`mixed`"),
        "{refused}"
    );

    let first = ["a".to_owned()];
    let second = ["c".to_owned()];
    assert!(
        capture()
            .walk_section_member_sets([
                ("first", &first[..], Some("second")),
                ("second", &second[..], None),
            ])
            .is_err(),
        "a pool falling back to a pool whose members attach another list is refused"
    );
}

/// L2 on hooks-attach v2: once a registration attaches its own list, a registration named like
/// the registration walk itself would be selected by a call naming the whole walk (W_MEMBER =
/// the instance), whose walk may pick any member, so the other members' lists would be skipped:
/// that configuration is refused when the seat is captured. So is a list naming one hook twice.
#[test]
fn a_registration_named_like_its_walk_or_a_list_naming_a_hook_twice_is_refused_at_capture() {
    let named_like_walk = nested_seat_config(
        "servers",
        "    xyz: { target: \"https://x.example\" }\n    \
         a: { target: \"https://a.example\", hooks: [fs] }\n",
    );
    assert!(
        Inputs::capture_walking(&named_like_walk, "xyz".into(), Some("xyz".into()), None).is_err(),
        "a registration named like the registration walk is refused once lists attach"
    );
    let twice = nested_seat_config(
        "servers",
        "    a: { target: \"https://a.example\", hooks: [fs, fs] }\n",
    );
    assert!(
        Inputs::capture_walking(&twice, "xyz".into(), Some("xyz".into()), None).is_err(),
        "a registration's list naming a hook twice is refused"
    );
}

/// [`nested_seat_config`] whose section block `rk` writes `section_hooks` as its section-level
/// `hooks:` list. The section reaches the seat as `resolve` hands it on: core's view of the section
/// (`DeployCfg::core_section`, the plane's bag with the lifted section words set back), carried raw
/// under the instance name among the endpoint resources.
fn sectioned_seat_config(key: &str, section_hooks: &str, registrations: &str) -> RootCfg {
    use crate::config::grammar::{Item, ItemKind, Standing};
    let grammar = crate::config::Grammar::new(Default::default(), Default::default(), Vec::new())
        .with_items(vec![Item {
            kind: ItemKind::Section,
            name: "xyz".to_owned(),
            module: "plane-xyz".to_owned(),
            image: "linked".to_owned(),
            standing: Standing::Counts,
        }])
        .with_section_keys([("rk".to_owned(), "xyz".to_owned())])
        .with_registration_paths([("xyz".to_owned(), vec![format!("/{key}/*")])]);
    let deploy = crate::config::deploy_from_yaml_str(
        &format!("rk:\n  hooks: {section_hooks}\n  {key}:\n{registrations}providers: {{}}\n"),
        &grammar,
    )
    .expect("a section list and registrations that attach hooks load");
    let base = crate::config::deploy_from_yaml_str(
        "store: { module: memory }\n",
        &crate::config::Grammar::empty(),
    )
    .unwrap();
    let mut cfg = crate::config::resolve(&base, &Default::default()).unwrap();
    cfg.min3 = crate::config::min3::parse_min3(&deploy).expect("the plane's keys are read");
    let written = deploy
        .core_section("xyz")
        .expect("the section `rk` is written for instance `xyz`");
    let raw: std::sync::Arc<dyn std::any::Any + Send + Sync> =
        std::sync::Arc::new(("xyz", written));
    cfg.endpoint_resources.insert("xyz", raw);
    for name in ["guard", "fs", "odd"] {
        cfg.hooks.insert(name.into(), definition());
    }
    cfg.global_hooks = vec!["guard".into()];
    cfg
}

/// docs/hooks.md "The other two planes": a section's `hooks:` (`tools.hooks`, `agents.hooks`) is
/// the reserved all-server (all-agent) attach and fires for EVERY registration of the section; a
/// server's (agent's) own `hooks:` list ADDS to it: it runs after the section's, for a call routed
/// to that registration only, and a registration with no list of its own runs the section's
/// alone. A name already in the section list fires once, at its first position. Section `rk`
/// attaches `odd` (beside the global gate `guard`); `a` lists [odd, fs], `b` none. A call routed
/// to `a` runs [guard, odd, fs] (`odd` once), to `b` [guard, odd]; a call naming no registration
/// is refused (fail closed), never given the section list alone.
#[tokio::test]
async fn a_sections_hooks_fire_for_every_registration_and_its_own_list_adds_after_them() {
    for key in ["servers", "agents"] {
        let cfg = sectioned_seat_config(
            key,
            "[odd]",
            "    a: { target: \"https://a.example\", hooks: [odd, fs] }\n    \
             b: { target: \"https://b.example\" }\n",
        );
        let inputs = Inputs::capture_walking(&cfg, "xyz".into(), Some("xyz".into()), None)
            .unwrap_or_else(|why| panic!("{key}: the seat captures: {why}"));
        let bound = bind_nested(&inputs)
            .await
            .unwrap_or_else(|why| panic!("{key}: the seat binds: {why}"));
        assert_eq!(
            gates_in(&bound, "xyz", "a"),
            Ok(vec!["guard".to_owned(), "odd".to_owned(), "fs".to_owned()]),
            "{key}: a call routed to `a` runs the section's list, then a's own, `odd` once"
        );
        assert_eq!(
            gates_in(&bound, "xyz", "b"),
            Ok(vec!["guard".to_owned(), "odd".to_owned()]),
            "{key}: `b`, with no list of its own, runs the section's list alone"
        );
        assert!(
            gates_in(&bound, "xyz", "").is_err(),
            "{key}: a call naming no registration is refused, never given the section list alone"
        );
    }
}
