// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::host_services::{
    KernelServices, NativeInvocationAdmission, Nest, NestDone, NestRoute, ServingGeneration,
};
use crate::host_units::UnitRecord;
use busbar_contract::kinds::codes::KindCode;
use busbar_contract::services::Caller;

#[path = "request_registration_tests.rs"]
mod registration_tests;

struct NoChildren;
impl NestRoute for NoChildren {
    fn nest(&self, _: InvocationContext, _: Nest, _: NestDone) {
        panic!("pre-admission cannot nest");
    }
}

/// A key that states every grant a fixture walk needs: key access is deny by default
/// (ARCH-DECISIONS 7), so a key with no list reaches nothing. `pool` and `server` (a command
/// registration's kind) are each `["*"]`.
fn every_scope_key(id: &str) -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: id.into(),
        enabled: true,
        allowed_scopes: Some(
            ["pool", "server"]
                .into_iter()
                .map(|kind| busbar_contract::records::ScopeRef {
                    kind: kind.into(),
                    value: crate::plane_grants::grant::ALL_ITEMS.into(),
                })
                .collect(),
        ),
        ..Default::default()
    })
}

fn context(unit: u64) -> (InvocationContext, NativeInvocationAdmission) {
    context_with_key(unit, every_scope_key("payer"))
}

fn context_with_key(
    unit: u64,
    key: Arc<VirtualKey>,
) -> (InvocationContext, NativeInvocationAdmission) {
    context_with_principal(unit, Some(key))
}

/// A unit whose record holds `principal`. Registration refuses `None` (a caller no credential
/// verified): see `an_unverified_caller_never_reaches_the_no_default_answer`.
fn context_with_principal(
    unit: u64,
    principal: Option<Arc<VirtualKey>>,
) -> (InvocationContext, NativeInvocationAdmission) {
    let core = Arc::new(KernelServices::new());
    let caller = Caller::for_test(Arc::from("seat"), KindCode::Plane);
    let lease = core.admit_native_invocation(&caller).unwrap();
    assert!(core.units().pre_admitted_for(
        unit,
        &caller,
        UnitRecord {
            principal,
            depth: 0,
            delegate: None,
        }
    ));
    let generation = Arc::new(ServingGeneration::try_new(core, Arc::new(NoChildren)).unwrap());
    (
        InvocationContext::new(generation, caller, unit).unwrap(),
        lease,
    )
}

fn allocation(context: InvocationContext) -> RequestAllocation {
    RequestAllocation::new(
        context,
        Arc::new(CostBasis::resolve_parts(None, 0, &Default::default())),
        100,
    )
    .unwrap()
}

#[test]
fn allocation_is_take_once_and_local_is_explicit() {
    let (context, _lease) = context(1);
    let pending = allocation(context.clone());
    assert!(RequestAllocation::new(
        context.clone(),
        Arc::new(CostBasis::resolve_parts(None, 0, &Default::default())),
        100
    )
    .is_err());
    assert!(!context.effects_allowed());
    let routes = RequestRoutes::new("seat", None, None, None).unwrap();
    let receipt = pending.local(&routes).unwrap();
    assert_eq!(receipt.member_set(), "seat\u{1f}");
    assert_eq!(receipt.domain(), &RequestDomain::Local);
    let committing = receipt.begin().unwrap();
    assert!(committing.is_live());
    assert_eq!(committing.key().id, "payer");
    assert!(!context.effects_allowed());
    drop(committing);
    assert!(!context.effects_allowed());
}

#[test]
fn ended_or_reused_record_cannot_admit() {
    let (context, _lease) = context(2);
    let routes = RequestRoutes::new("seat", None, None, None).unwrap();
    let receipt = allocation(context.clone()).local(&routes).unwrap();
    context.generation().core().units().ended(2);
    assert!(receipt.begin().is_err());
    assert!(!context.effects_allowed());
}

#[test]
fn foreign_seat_and_foreign_walk_cannot_bind_a_route() {
    let (ctx, _lease) = context(3);
    let routes = RequestRoutes::new("other", None, None, None).unwrap();
    assert!(allocation(ctx).local(&routes).is_err());
    let (first, _lease_a) = context(4);
    let (second, _lease_b) = context(5);
    let walk = RequestWalk::new(&second).unwrap();
    assert!(!walk.accepts(&first));
}

#[test]
fn unknown_forward_never_becomes_local_or_registration() {
    let (context, _lease) = context(6);
    let walk = RequestWalk::new(&context).unwrap();
    let routes = RequestRoutes::new("seat", None, None, None).unwrap();
    assert!(allocation(context)
        .forward(&routes, &walk, Some("unknown"))
        .is_err());
}

#[test]
fn pending_registration_does_not_replace_an_existing_unit() {
    let (context, _lease) = context(7);
    let stranger = Caller::for_test(Arc::from("seat"), KindCode::Plane);
    assert!(!context.generation().core().units().pre_admitted_for(
        7,
        &stranger,
        UnitRecord::default()
    ));
    assert_eq!(context.principal().unwrap().id, "payer");
    assert!(!context.effects_allowed());
}

#[test]
fn retiring_old_context_preserves_a_reused_numeric_allocation() {
    let (old, _lease) = context(17);
    let core = old.generation().core();
    core.units().ended(old.unit());
    let caller = Caller::for_test(Arc::from("seat"), KindCode::Plane);
    let _new_lease = core.admit_native_invocation(&caller).unwrap();
    assert!(core.units().pre_admitted_for(
        old.unit(),
        &caller,
        UnitRecord {
            principal: Some(Arc::new(VirtualKey {
                id: "new-payer".into(),
                enabled: true,
                ..Default::default()
            })),
            depth: 0,
            delegate: None,
        }
    ));
    let new = InvocationContext::new(old.generation().clone(), caller, old.unit()).unwrap();
    old.retire();
    assert!(new.is_live());
    assert_eq!(new.principal().unwrap().id, "new-payer");
    new.retire();
    assert!(!new.is_live());
}

fn catalog_routes() -> RequestRoutes {
    catalog_routes_with(Some(Arc::from("pool")))
}

fn catalog_routes_with(scope_kind: Option<Arc<str>>) -> RequestRoutes {
    RequestRoutes::new("seat", scope_kind, Some(catalog_plan()), None).unwrap()
}

/// The seat's provider catalog: walks `p` and `q` and the member `m` walked on its own.
fn catalog_plan() -> Arc<CatalogPlan> {
    use crate::config::{self, providers};
    use crate::plane_driver::provider_catalog::ProviderPlane;
    let grammar = crate::tests::pools_grammar("seat");
    let definitions = providers::catalog_from_str(
        "provider:\n  protocol: wire\n  base_url: https://upstream.example\n",
        &grammar,
    )
    .unwrap();
    let deployment = config::deploy_from_yaml_str("providers:\n  provider: {api_key: none}\npools:\n  models:\n    m:\n      provider: provider\n      upstream_model: wire-m\n  p: {members: [m]}\n  q: {members: [m]}\n", &grammar).unwrap();
    let mut resolved = config::resolve_with_provider_planes(
        &deployment,
        &definitions,
        &[ProviderPlane {
            instance: "seat".into(),
            image: "image".into(),
            protocols: ["wire".into()].into(),
            schema: r#"{"type":"object","additionalProperties":false}"#.into(),
            member_paths: vec!["/models/*".into()],
            group_paths: vec!["/*".into()],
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
    .unwrap();
    Arc::new(resolved.catalogs.remove("seat").unwrap())
}

#[test]
fn named_pool_and_direct_model_have_distinct_admitted_scope() {
    let routes = catalog_routes();
    for (unit, selector, domain, pool) in [
        (11, "p", RequestDomain::Named("p".into()), "seat\u{1f}p"),
        (12, "q", RequestDomain::Named("q".into()), "seat\u{1f}q"),
        (13, "m", RequestDomain::Named("m".into()), "seat\u{1f}m"),
    ] {
        let (ctx, _lease) = context(unit);
        let walk = RequestWalk::new(&ctx).unwrap();
        let receipt = allocation(ctx)
            .forward(&routes, &walk, Some(selector))
            .unwrap();
        assert_eq!(receipt.domain(), &domain);
        assert_eq!(receipt.member_set(), pool);
        assert_eq!(
            **receipt
                .member_grants()
                .get(receipt.walk_key().unwrap())
                .unwrap(),
            ["seat\u{1f}m"]
        );
        assert_ne!(
            receipt.walk_key(),
            Some(pool),
            "internal routing keys are not operator monetary scopes"
        );
    }
    for selector in ["wire-m", "unknown", ""] {
        let (ctx, _lease) = context(14);
        let walk = RequestWalk::new(&ctx).unwrap();
        assert!(allocation(ctx)
            .forward(&routes, &walk, Some(selector))
            .is_err());
    }
}

/// The `allowed_pools` table on the catalog seat (scope kind "pool", as the root states it for
/// the seat that walks core's catalog), under deny by default (ARCH-DECISIONS 7): a restricted key
/// reaches its pool and is refused (Scope, answered 403) on another; a key granted `pool: ["*"]`
/// reaches every pool; a key that states no grant, the anonymous key included, reaches none.
/// With no kind stated, no key reaches anything.
#[test]
fn scope_kind_pool_judges_allowed_pools_as_v155_did() {
    let restricted = || {
        Arc::new(VirtualKey {
            id: "restricted".into(),
            enabled: true,
            allowed_scopes: Some(vec![busbar_contract::records::ScopeRef::of("pool", "p")]),
            ..Default::default()
        })
    };
    let every_pool = || {
        Arc::new(VirtualKey {
            id: "every-pool".into(),
            enabled: true,
            allowed_scopes: Some(vec![busbar_contract::records::ScopeRef::of(
                "pool",
                crate::plane_grants::grant::ALL_ITEMS,
            )]),
            ..Default::default()
        })
    };
    let no_grant = || {
        Arc::new(VirtualKey {
            id: "no-grant".into(),
            enabled: true,
            ..Default::default()
        })
    };
    let anonymous = || {
        Arc::new(VirtualKey {
            id: crate::auth::native_chain::ANONYMOUS.into(),
            generation_hash: crate::auth::native_chain::ANONYMOUS.into(),
            name: crate::auth::native_chain::ANONYMOUS.into(),
            enabled: true,
            ..Default::default()
        })
    };
    let table: Vec<(&str, Arc<VirtualKey>, &str, bool)> = vec![
        ("restricted key, its pool", restricted(), "p", true),
        ("restricted key, another pool", restricted(), "q", false),
        ("every-pool key", every_pool(), "q", true),
        ("every-pool key, its first pool", every_pool(), "p", true),
        ("key with no grant", no_grant(), "q", false),
        ("anonymous key with no grant", anonymous(), "q", false),
    ];
    for (unit, (case, key, selector, admitted)) in (40..).zip(table) {
        let (ctx, _lease) = context_with_key(unit, key);
        let walk = RequestWalk::new(&ctx).unwrap();
        let resolved = allocation(ctx).forward(&catalog_routes(), &walk, Some(selector));
        assert_eq!(resolved.is_ok(), admitted, "{case}");
        if !admitted {
            assert!(matches!(resolved, Err(AdmissionError::Scope)), "{case}");
        }
    }
    for (unit, key) in [(50, restricted()), (51, every_pool())] {
        let (ctx, _lease) = context_with_key(unit, key);
        let walk = RequestWalk::new(&ctx).unwrap();
        assert!(matches!(
            allocation(ctx).forward(&catalog_routes_with(None), &walk, Some("p")),
            Err(AdmissionError::Scope)
        ));
    }
}

/// I17 (verification): a direct route (`ROUTE_DIRECT`) to a name that is no configured entry is
/// refused as an unknown route, even for a key that grants every pool. It goes through
/// `RequestAllocation::forward`, the call the plane door makes (`port_admission`). Every
/// forwarded name resolves through `RequestRoutes::held`, so the key's wildcard grant
/// (`granted_known`) never reaches an uncatalogued name.
#[test]
fn a_direct_route_to_an_unconfigured_name_is_refused_for_a_key_that_grants_every_pool() {
    let routes = catalog_routes();
    for (unit, selector) in [(60, "unconfigured-model"), (61, "wire-unconfigured")] {
        let (ctx, _lease) = context(unit);
        let walk = RequestWalk::new(&ctx).unwrap();
        assert!(
            matches!(
                allocation(ctx).forward(&routes, &walk, Some(selector)),
                Err(AdmissionError::Route)
            ),
            "the unconfigured direct name {selector:?} is refused as an unknown route"
        );
    }
    let (ctx, _lease) = context(62);
    let walk = RequestWalk::new(&ctx).unwrap();
    assert!(
        allocation(ctx).forward(&routes, &walk, Some("m")).is_ok(),
        "the configured direct model is admitted for the same key"
    );
    assert!(!routes
        .listed_for(&every_scope_key("payer"))
        .any(|name| name == "unconfigured-model"));
}

#[test]
fn pool_grant_cannot_be_used_for_direct_model_or_another_pool() {
    let routes = catalog_routes();
    for (selector, allowed) in [("p", true), ("q", false), ("m", false)] {
        let (ctx, _lease) = context_with_key(
            15,
            Arc::new(VirtualKey {
                id: "payer".into(),
                enabled: true,
                allowed_scopes: Some(vec![busbar_contract::records::ScopeRef::of("pool", "p")]),
                ..Default::default()
            }),
        );
        let walk = RequestWalk::new(&ctx).unwrap();
        let resolved = allocation(ctx).forward(&routes, &walk, Some(selector));
        assert_eq!(resolved.is_ok(), allowed);
        if let Ok(receipt) = resolved {
            assert_eq!(
                receipt.member_grants().len(),
                1,
                "a pool-only grant cannot leak another fallback or direct route"
            );
        }
    }
}

/// 1.5.5 `llm_pool_member_scope_is_judged_at_the_pool_not_the_member` (LEDGER S-R10): on the
/// catalog seat a pool is granted by its own name only. A key granted the pool walks exactly its
/// member; a key granted only that member is granted no pool and is refused Scope (403), since
/// no catalog pool is member-granted.
#[test]
fn a_member_scope_is_no_pool_grant_on_the_catalog_seat() {
    let routes = catalog_routes();
    let key = |scope: &str| {
        Arc::new(VirtualKey {
            id: format!("granted-{scope}"),
            enabled: true,
            allowed_scopes: Some(vec![busbar_contract::records::ScopeRef::of("pool", scope)]),
            ..Default::default()
        })
    };
    let (ctx, _lease) = context_with_key(16, key("p"));
    let walk = RequestWalk::new(&ctx).unwrap();
    let receipt = allocation(ctx).forward(&routes, &walk, Some("p")).unwrap();
    assert_eq!(
        **receipt
            .member_grants()
            .get(receipt.walk_key().unwrap())
            .unwrap(),
        ["seat\u{1f}m"],
        "a key granted the pool reaches its member"
    );
    for pool in ["p", "q"] {
        let (ctx, _lease) = context_with_key(17, key("m"));
        let walk = RequestWalk::new(&ctx).unwrap();
        assert_eq!(
            allocation(ctx)
                .forward(&routes, &walk, Some(pool))
                .map(|_| ()),
            Err(AdmissionError::Scope),
            "a key granted only member m is not granted pool {pool}"
        );
    }
}

#[test]
fn real_admission_view_keeps_selected_pool_and_rejects_retired_authority() {
    crate::tests::bind_llm_plane();
    use crate::config::groups::GroupCfg;
    use crate::governance::{AdmissionViewUnavailable, GovState};
    use crate::plane_driver::{EndPost, PlaneMoney, UnitEnd};
    use crate::teller::{Ended, UnitCtx};
    struct Posted;
    impl EndPost for Posted {
        fn post(&self, _: &UnitCtx, _: Ended) {}
    }
    let group: GroupCfg = busbar_contract::yaml::from_str("limits:\n - {requests: 5, per: total, pool: p}\n - {requests: 9, per: total, pool: q}\n - {budget: 100, per: total}\n").unwrap();
    let cost = Arc::new(CostBasis::resolve_parts(
        None,
        0,
        &[("g".into(), group)].into(),
    ));
    let (ctx, _lease) = context_with_key(
        16,
        Arc::new(VirtualKey {
            id: "payer".into(),
            enabled: true,
            group: Some("g".into()),
            allowed_scopes: Some(vec![busbar_contract::records::ScopeRef::of(
                "pool",
                crate::plane_grants::grant::ALL_ITEMS,
            )]),
            ..Default::default()
        }),
    );
    let walk = RequestWalk::new(&ctx).unwrap();
    let routes = catalog_routes();
    let receipt = RequestAllocation::new(ctx.clone(), cost, 100)
        .unwrap()
        .forward(&routes, &walk, Some("p"))
        .unwrap();
    let store = futures::executor::block_on(crate::real_store::core());
    let gov =
        Arc::new(futures::executor::block_on(GovState::new_with_core(store, None, None)).unwrap());
    let money = PlaneMoney::new(gov.clone(), Arc::new(Posted));
    let admitted = money
        .admit_existing(
            receipt.begin().unwrap(),
            Arc::from([]),
            super::super::money::FeeRefund::CallerStatus,
        )
        .unwrap();
    assert!(ctx.effects_allowed());
    assert!(admitted.accepts_walk(&walk));
    assert!(admitted.accepts_route(&routes, Some("p")));
    assert!(!admitted.accepts_route(&routes, Some("q")));
    assert!(
        !admitted.accepts_route(&catalog_routes(), Some("p")),
        "a new generation's lookalike route table cannot replace the captured one"
    );
    let stranger = RequestWalk::new(&ctx).unwrap();
    assert!(
        !admitted.accepts_walk(&stranger),
        "same unit is insufficient to replace the retained walk"
    );
    for _ in 0..2 {
        let view = gov.admitted_view(&admitted).unwrap();
        assert!(view
            .budgets
            .iter()
            .any(|bucket| bucket.member_set.as_deref() == Some("p")));
        assert!(view
            .budgets
            .iter()
            .all(|bucket| bucket.member_set.as_deref() != Some("q")));
        assert_eq!(view.rate_headroom, Some(0.8));
    }
    let other_store = futures::executor::block_on(crate::real_store::core());
    let other =
        futures::executor::block_on(GovState::new_with_core(other_store, None, None)).unwrap();
    assert!(matches!(
        other.admitted_view(&admitted),
        Err(AdmissionViewUnavailable::ForeignGovernor)
    ));
    let parent = money.parent_money(admitted.unit(), admitted.key()).unwrap();
    let child_caller = Caller::for_test(Arc::from("seat"), KindCode::Plane);
    let _child_lease = ctx
        .generation()
        .core()
        .admit_native_invocation(&child_caller)
        .unwrap();
    assert!(ctx.generation().core().units().pre_admitted_for(
        18,
        &child_caller,
        UnitRecord {
            principal: Some(admitted.key().clone()),
            depth: 1,
            delegate: None,
        }
    ));
    let child_context = InvocationContext::new(ctx.generation().clone(), child_caller, 18).unwrap();
    let child_walk = RequestWalk::new(&child_context).unwrap();
    let child_receipt = RequestAllocation::new(child_context.clone(), parent.cost().clone(), 101)
        .unwrap()
        .forward(&routes, &child_walk, Some("q"))
        .unwrap();
    let child = money
        .admit_existing_child(
            child_receipt.begin().unwrap(),
            &parent,
            Arc::from([]),
            super::super::money::FeeRefund::CallerStatus,
        )
        .unwrap();
    assert_eq!(child.domain(), &RequestDomain::Named("q".into()));
    assert_eq!(
        child.member_set(),
        admitted.member_set(),
        "child routing cannot replace the parent's admitted monetary scope"
    );
    assert_eq!(child.arrived(), admitted.arrived());
    let child_view = gov.admitted_view(&child).unwrap();
    assert_eq!(
        child_view.rate_headroom,
        Some(0.8),
        "a child takes no second request admission"
    );
    assert!(child_view
        .budgets
        .iter()
        .any(|bucket| bucket.member_set.as_deref() == Some("p")));
    assert!(child_view
        .budgets
        .iter()
        .all(|bucket| bucket.member_set.as_deref() != Some("q")));
    money.settle_end_as(
        child.unit(),
        UnitEnd {
            caller_status: 200,
            cut: false,
            refused_unspent: false,
        },
    );
    child_context.retire();
    money.settle_end_as(
        admitted.unit(),
        UnitEnd {
            caller_status: 200,
            cut: false,
            refused_unspent: false,
        },
    );
    ctx.generation().core().units().ended(ctx.unit());
    assert!(matches!(
        gov.admitted_view(&admitted),
        Err(AdmissionViewUnavailable::Stale)
    ));
}

#[path = "../money/selected_admission_tests.rs"]
mod selected_money;

#[path = "../money/selected_reserve_tests.rs"]
mod selected_reserve;

#[path = "../money/arrival_window_tests.rs"]
mod arrival_window;

#[test]
fn command_registration_retains_the_real_definition_without_a_url_walk() {
    use crate::upstreams::{
        ConfiguredUpstreams, ProgramPin, StdioCommand, UpstreamDef, UpstreamTls,
    };
    let definition = Arc::new(UpstreamDef {
        name: "command".into(),
        resource: None,
        allow_private: false,
        insecure_transport: None,
        url: None,
        command: Some(StdioCommand {
            argv: vec!["/usr/bin/true".into()],
            env: vec![],
            cwd: None,
            pin: ProgramPin::Unpinned,
            idle_s: 30,
        }),
        tls: UpstreamTls {
            pin_spki: vec![],
            client_identity: None,
            trust: None,
        },
        auth: None,
    });
    let table = Arc::new(ConfiguredUpstreams::from_definitions(
        [("command".into(), definition.clone())].into(),
    ));
    let routes = RequestRoutes::new("seat", Some(Arc::from("server")), None, None)
        .unwrap()
        .with_registrations(table)
        .unwrap();
    let (ctx, _lease) = context(19);
    let receipt = allocation(ctx)
        .registration(&routes, None, "command")
        .unwrap();
    assert!(Arc::ptr_eq(
        receipt.registered_command().unwrap(),
        &definition
    ));
    assert_eq!(receipt.domain(), &RequestDomain::Named("command".into()));
    assert!(
        receipt.walk_key().is_none(),
        "a command cannot masquerade as an HTTP exchange"
    );
    assert!(receipt.member_grants().is_empty());
    for (model, selected) in [(Some("unknown"), "command"), (None, "missing")] {
        let (ctx, _lease) = context(20);
        assert!(allocation(ctx)
            .registration(&routes, model, selected)
            .is_err());
    }
    let (ctx, _lease) = context_with_key(
        21,
        Arc::new(VirtualKey {
            id: "denied".into(),
            enabled: true,
            allowed_scopes: Some(vec![]),
            ..Default::default()
        }),
    );
    assert!(allocation(ctx)
        .registration(&routes, None, "command")
        .is_err());
}

/// BYOK-MODEL rule 3 at REQUEST level (designer 2A-sec T3): on a seat whose walk `p` is a Caller-source member
/// set (its members' carrier fixed at assembly, so `caller_grant_kinds` gives it the caller-credential kind) a
/// caller WITHOUT `allow_caller_credential` is refused (Scope, 403) by the one reach check at admission, the call
/// the plane door makes before any unit or far end exists, so no admitted head is captured or read (the work
/// counter stays still). An `allowed_<root term>` grant (`allowed_pools`, kind `pool`), even `["*"]` or naming
/// the set, never reaches it; the caller-credential grant naming it, or `["*"]`, does, and reaches no Operator set.
#[test]
fn rule3_a_caller_source_set_is_reached_by_the_caller_credential_grant_only() {
    use crate::auth_bindings::caller_source::{
        caller_work, choose_carrier, CALLER_CREDENTIAL_KIND,
    };
    use crate::plane_grants::grant::ALL_ITEMS;
    use busbar_contract::records::ScopeRef;
    let mut plan = (*catalog_plan()).clone();
    let walk = plan.select("p").expect("`p` routes").to_owned();
    let carrier = choose_carrier(
        &[busbar_ports::auth::DeclaredCarrier {
            place: busbar_ports::auth::CarrierPlace::Header,
            field: "x-api-key".into(),
            scheme: None,
            proof: false,
        }],
        &[],
    )
    .expect("one readable carrier");
    for ((at, _), target) in plan.targets.iter_mut() {
        if *at == walk {
            target.credential_mode = busbar_contract::config::UpstreamCreds::Passthrough;
            target.caller_carrier = Some(carrier.clone());
        }
    }
    let routes =
        RequestRoutes::new("seat", Some(Arc::from("pool")), Some(Arc::new(plan)), None).unwrap();
    let key = |scopes: Vec<ScopeRef>| {
        Arc::new(VirtualKey {
            id: "caller".into(),
            enabled: true,
            allowed_scopes: Some(scopes),
            ..Default::default()
        })
    };
    let pools = |item: &str| ScopeRef::of("pool", item);
    let granted = |item: &str| ScopeRef::of(CALLER_CREDENTIAL_KIND, item);
    let table: Vec<(&str, Vec<ScopeRef>, &str, bool)> = vec![
        ("no grant at all", Vec::new(), "p", false),
        ("allowed_pools: [*]", vec![pools(ALL_ITEMS)], "p", false),
        ("allowed_pools naming the set", vec![pools("p")], "p", false),
        (
            "allow_caller_credential naming the set",
            vec![granted("p")],
            "p",
            true,
        ),
        (
            "allow_caller_credential: [*]",
            vec![granted(ALL_ITEMS)],
            "p",
            true,
        ),
        (
            "allow_caller_credential naming another set",
            vec![granted("q")],
            "p",
            false,
        ),
        (
            "allow_caller_credential reaches no Operator set",
            vec![granted(ALL_ITEMS)],
            "q",
            false,
        ),
        (
            "control: allowed_pools still reaches the Operator set",
            vec![pools(ALL_ITEMS)],
            "q",
            true,
        ),
    ];
    for (unit, (case, scopes, selector, admitted)) in (70..).zip(table) {
        let (ctx, _lease) = context_with_key(unit, key(scopes));
        let walk = RequestWalk::new(&ctx).unwrap();
        let before = caller_work();
        let resolved = allocation(ctx).forward(&routes, &walk, Some(selector));
        assert_eq!(resolved.is_ok(), admitted, "{case}");
        if !admitted {
            assert!(matches!(resolved, Err(AdmissionError::Scope)), "{case}");
        }
        assert_eq!(
            caller_work(),
            before,
            "{case}: no head is read at admission"
        );
    }
}

/// The llm plane's settings schema, as much of it as says which member keys are the plane's own: a
/// model owns `upstream_model` (its far-end name), `default_max_tokens`, `reasoning` and
/// `prompt_caching`; a pool member owns `reasoning`.
const LLM_SETTINGS_SCHEMA: &str = r##"{"$defs":{"set":{"properties":{"members":{"items":{"properties":{"reasoning":{}}}}}}},"properties":{"models":{"additionalProperties":{"properties":{"upstream_model":{"x-busbar-role":"upstream-name"},"default_max_tokens":{},"reasoning":{},"prompt_caching":{}}}},"pools":{"additionalProperties":{"$ref":"#/$defs/set"}}},"additionalProperties":{"$ref":"#/$defs/set"}}"##;

/// [`catalog_routes`] with the set `p` a Caller-source set (BYOK-MODEL: its member's carrier fixed at
/// assembly); `q` and the member `m` walked on its own stay Operator-source.
fn caller_source_routes() -> RequestRoutes {
    let mut plan = (*catalog_plan()).clone();
    let walk = plan.select("p").expect("the set `p` is held").to_owned();
    let carrier = crate::auth_bindings::caller_source::choose_carrier(
        &[busbar_ports::auth::DeclaredCarrier {
            place: busbar_ports::auth::CarrierPlace::Header,
            field: "x-upstream-key".into(),
            scheme: None,
            proof: false,
        }],
        &[],
    )
    .expect("a header carrier no chain position reads");
    for ((at, _), target) in plan.targets.iter_mut() {
        if *at == walk {
            target.credential_mode = busbar_contract::config::UpstreamCreds::Passthrough;
            target.caller_carrier = Some(carrier.clone());
        }
    }
    RequestRoutes::new("seat", Some(Arc::from("pool")), Some(Arc::new(plan)), None).unwrap()
}

fn scoped_key(
    id: &str,
    scopes: Option<Vec<busbar_contract::records::ScopeRef>>,
) -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: id.into(),
        enabled: true,
        allowed_scopes: scopes,
        ..Default::default()
    })
}

fn caller_scope(set: &str) -> busbar_contract::records::ScopeRef {
    busbar_contract::records::ScopeRef::of(
        crate::auth_bindings::caller_source::CALLER_CREDENTIAL_KIND,
        set,
    )
}

/// BYOK K2: a 1.5.5 key that stated no grant is carried by the upgrade as `[\"*\"]` of the legacy
/// kind only (`records::self_keys::keep_group_reach`), and a key still stating no list reaches nothing:
/// neither reaches a Caller-source set (1.5.5 refused keys beside passthrough, so no upgraded key held
/// this reach). The Operator-source set beside it is still reached by the upgraded key.
#[test]
fn an_unscoped_1_5_5_key_does_not_reach_a_caller_source_set() {
    let routes = caller_source_routes();
    let upgraded = || {
        scoped_key(
            "vk_155",
            Some(vec![busbar_contract::records::ScopeRef::of(
                "pool",
                crate::plane_grants::grant::ALL_ITEMS,
            )]),
        )
    };
    for (unit, case, key) in [
        (70, "a key stating no list", scoped_key("vk_155_none", None)),
        (71, "the upgraded 1.5.5 key", upgraded()),
    ] {
        let (ctx, _lease) = context_with_key(unit, key);
        let walk = RequestWalk::new(&ctx).unwrap();
        assert!(
            matches!(
                allocation(ctx).forward(&routes, &walk, Some("p")),
                Err(AdmissionError::Scope)
            ),
            "{case}"
        );
    }
    let (ctx, _lease) = context_with_key(72, upgraded());
    let walk = RequestWalk::new(&ctx).unwrap();
    assert!(
        allocation(ctx).forward(&routes, &walk, Some("q")).is_ok(),
        "the Operator-source set stays reached"
    );
}

/// BYOK K2/rule 3: a verified caller WITHOUT `allow_caller_credential` of the set is refused by the walk
/// (Scope, 403) when it names the Caller-source set, before any credential is resolved (the head is
/// read only at the resolution point of an admitted unit): `["*"]` of the seat's own kind does not reach
/// it, nor a caller-credential grant of another set, nor no grant at all.
#[test]
fn a_keys_verified_caller_without_the_grant_is_refused_before_the_head_is_read() {
    let routes = caller_source_routes();
    for (unit, case, key) in [
        (
            73,
            "every item of the seat's kind",
            scoped_key(
                "vk_pools",
                Some(vec![busbar_contract::records::ScopeRef::of(
                    "pool",
                    crate::plane_grants::grant::ALL_ITEMS,
                )]),
            ),
        ),
        (
            74,
            "the grant of another set",
            scoped_key("vk_other", Some(vec![caller_scope("q")])),
        ),
        (75, "no grant", scoped_key("vk_none", Some(Vec::new()))),
    ] {
        let (ctx, _lease) = context_with_key(unit, key);
        let walk = RequestWalk::new(&ctx).unwrap();
        assert!(
            matches!(
                allocation(ctx).forward(&routes, &walk, Some("p")),
                Err(AdmissionError::Scope)
            ),
            "{case}"
        );
    }
}

/// BYOK K1: the key's `allow_caller_credential: [p]` (stored as kind `caller_credential`) reaches the
/// Caller-source set `p` and nothing else, and the unit is the key's own: attributed (and so limited
/// and audited) as that key, never as another principal.
#[test]
fn a_caller_source_walk_is_reached_by_the_grant_alone_and_attributed_to_the_key() {
    let routes = caller_source_routes();
    let key = || scoped_key("vk_byok", Some(vec![caller_scope("p")]));
    let (ctx, _lease) = context_with_key(76, key());
    let walk = RequestWalk::new(&ctx).unwrap();
    let receipt = allocation(ctx)
        .forward(&routes, &walk, Some("p"))
        .expect("the grant reaches `p`");
    assert_eq!(receipt.domain(), &RequestDomain::Named("p".into()));
    assert_eq!(
        **receipt
            .member_grants()
            .get(receipt.walk_key().unwrap())
            .unwrap(),
        ["seat\u{1f}m"]
    );
    let committing = receipt.begin().unwrap();
    assert_eq!(committing.key().id, "vk_byok", "served as itself");
    drop(committing);
    for (unit, selector) in [(77, "q"), (78, "m")] {
        let (ctx, _lease) = context_with_key(unit, key());
        let walk = RequestWalk::new(&ctx).unwrap();
        assert!(
            matches!(
                allocation(ctx).forward(&routes, &walk, Some(selector)),
                Err(AdmissionError::Scope)
            ),
            "{selector}: the caller grant reaches no Operator-source walk"
        );
    }
}

/// Outside finding (byok-tests): a member listing shows a key exactly the names admission would let it call, so a
/// Caller-source set is listed only under the grant that reaches it (`allow_caller_credential`), never under
/// `["*"]` of the seat's own kind, which cannot reach it (rule 3).
#[test]
fn a_caller_source_set_is_listed_only_to_a_key_whose_grant_reaches_it() {
    let routes = caller_source_routes();
    let pools = scoped_key(
        "vk_pools",
        Some(vec![busbar_contract::records::ScopeRef::of(
            "pool",
            crate::plane_grants::grant::ALL_ITEMS,
        )]),
    );
    let listed: Vec<String> = routes.listed_for(&pools).collect();
    assert!(
        !listed.iter().any(|name| name == "p"),
        "`[\"*\"]` of the seat's kind does not reach the Caller-source set `p`: {listed:?}"
    );
    assert!(listed.iter().any(|name| name == "q"), "{listed:?}");
    let granted = scoped_key("vk_byok", Some(vec![caller_scope("p")]));
    let listed: Vec<String> = routes.listed_for(&granted).collect();
    assert!(listed.iter().any(|name| name == "p"), "{listed:?}");
    assert!(!listed.iter().any(|name| name == "q"), "{listed:?}");
}

/// BYOK-MODEL B1 (designer 2A-sec 15:40), the grant half: a spill is reached only under the grant a direct
/// call of its target needs. Caller-source set `a` falls back to Caller-source set `b` (one provider, one
/// carrier: the one fallback assembly admits); a key granted `allow_caller_credential: [a]` alone is admitted
/// on `a` and its grants hold `a`'s walk only, so the walk never spills into `b` for it; a key granted both
/// holds both walks.
#[test]
fn a_spill_is_judged_by_the_targets_own_grant() {
    use crate::config::{self, providers};
    use crate::plane_driver::provider_catalog::ProviderPlane;
    let grammar = crate::tests::pools_grammar("seat");
    let definitions = providers::catalog_from_str(
        "provider:\n  protocol: wire\n  base_url: https://upstream.example\n",
        &grammar,
    )
    .unwrap();
    let deployment = config::deploy_from_yaml_str("providers:\n  provider: {api_key: none}\npools:\n  models:\n    m:\n      provider: provider\n      upstream_model: wire-m\n  a: {members: [m], upstream_credentials: passthrough, on_exhausted: {fallback_set: b}}\n  b: {members: [m], upstream_credentials: passthrough}\n", &grammar).unwrap();
    let mut resolved = config::resolve_with_provider_planes(
        &deployment,
        &definitions,
        &[ProviderPlane {
            instance: "seat".into(),
            image: "image".into(),
            protocols: ["wire".into()].into(),
            schema: r#"{"type":"object","additionalProperties":false}"#.into(),
            member_paths: vec!["/models/*".into()],
            group_paths: vec!["/*".into()],
            words: busbar_contract::member_set::MemberSetWords {
                set: "pool",
                sets: "pools",
                member: "model",
                members: "models",
            },
            want_keys: vec!["context_max".into()],
            settings_schema: Some(LLM_SETTINGS_SCHEMA.into()),
            caller_carriers: vec![busbar_ports::plane::ProtocolCallerCarrier {
                protocol: "wire".into(),
                carrier: busbar_ports::auth::DeclaredCarrier {
                    place: busbar_ports::auth::CarrierPlace::Header,
                    field: "x-api-key".into(),
                    scheme: None,
                    proof: false,
                },
            }],
        }],
    )
    .unwrap();
    let routes = RequestRoutes::new(
        "seat",
        Some(Arc::from("pool")),
        Some(Arc::new(resolved.catalogs.remove("seat").unwrap())),
        None,
    )
    .unwrap();
    let granted = |sets: &[&str]| {
        Arc::new(VirtualKey {
            id: "byok".into(),
            enabled: true,
            allowed_scopes: Some(
                sets.iter()
                    .map(|set| {
                        busbar_contract::records::ScopeRef::of(
                            crate::auth_bindings::caller_source::CALLER_CREDENTIAL_KIND,
                            *set,
                        )
                    })
                    .collect(),
            ),
            ..Default::default()
        })
    };
    for (unit, sets, walks) in [(90, &["a"][..], 1), (91, &["a", "b"][..], 2)] {
        let (ctx, _lease) = context_with_key(unit, granted(sets));
        let walk = RequestWalk::new(&ctx).unwrap();
        let receipt = allocation(ctx)
            .forward(&routes, &walk, Some("a"))
            .expect("the grant of `a` admits a call of `a`");
        assert_eq!(receipt.member_grants().len(), walks, "{sets:?}");
        assert!(receipt
            .member_grants()
            .contains_key(receipt.walk_key().unwrap()));
    }
    // A key granted `b` alone is not admitted on `a`.
    let (ctx, _lease) = context_with_key(92, granted(&["b"]));
    let walk = RequestWalk::new(&ctx).unwrap();
    assert!(allocation(ctx).forward(&routes, &walk, Some("a")).is_err());
}
