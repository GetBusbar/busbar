// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors
use super::*;
use crate::upstreams::{ConfiguredUpstreams, ProgramPin, StdioCommand, UpstreamDef, UpstreamTls};

fn definition(name: &str, command: bool) -> Arc<UpstreamDef> {
    Arc::new(UpstreamDef {
        name: name.into(),
        resource: None,
        allow_private: false,
        insecure_transport: None,
        url: (!command).then(|| "https://upstream.example".into()),
        command: command.then(|| StdioCommand {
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
    })
}

fn table(definitions: &[Arc<UpstreamDef>]) -> Arc<ConfiguredUpstreams> {
    Arc::new(ConfiguredUpstreams::from_definitions(
        definitions
            .iter()
            .map(|d| (d.name.clone(), d.clone()))
            .collect(),
    ))
}

#[test]
fn command_scope_cannot_alias_a_catalog_or_an_unrelated_default_registration() {
    for name in ["p", "m"] {
        assert!(catalog_routes()
            .with_registrations(table(&[definition(name, true)]))
            .is_err());
    }
    let registrations = table(&[definition("seat", true), definition("http", false)]);
    let default = Arc::new(SeatMemberSet::of("seat", &registrations).unwrap());
    assert!(RequestRoutes::new("seat", None, None, Some(default))
        .unwrap()
        .with_registrations(registrations)
        .is_err());
    let routes = RequestRoutes::new("seat", None, None, None)
        .unwrap()
        .with_registrations(table(&[definition("http", false)]))
        .unwrap();
    let (ctx, _lease) = context(31);
    assert!(
        allocation(ctx).registration(&routes, None, "http").is_err(),
        "a URL definition cannot become a command by selection"
    );
}

#[tokio::test]
async fn command_uses_original_pool_chain_and_one_request_count() {
    crate::tests::bind_llm_plane();
    use crate::config::groups::GroupCfg;
    use crate::plane_driver::{EndPost, PlaneMoney};
    struct Posted;
    impl EndPost for Posted {
        fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
    }
    let root: GroupCfg = busbar_contract::yaml::from_str(
        "limits:\n - {requests: 4, per: total}\n - {budget: 100, per: total}\n",
    )
    .unwrap();
    let leaf: GroupCfg = busbar_contract::yaml::from_str("parent: root\nlimits:\n - {requests: 1, per: total, pool: command}\n - {requests: 9, per: total, pool: other}\n - {budget: 70, per: total, pool: command}\n").unwrap();
    let cost = Arc::new(CostBasis::resolve_parts(
        None,
        0,
        &[("root".into(), root), ("leaf".into(), leaf)].into(),
    ));
    let key = Arc::new(VirtualKey {
        id: "payer".into(),
        enabled: true,
        group: Some("leaf".into()),
        allowed_scopes: Some(vec![server_every()]),
        ..Default::default()
    });
    let plan = cost.plan_chain(&key).unwrap();
    let command = definition("command", true);
    let other = definition("other", true);
    let registrations = table(&[command.clone(), other]);
    let routes = RequestRoutes::new("seat", Some(Arc::from("server")), None, None)
        .unwrap()
        .with_registrations(registrations.clone())
        .unwrap();
    let (ctx, _lease) = context_with_key(32, key.clone());
    let receipt = RequestAllocation::new(ctx.clone(), cost.clone(), 100)
        .unwrap()
        .registration(&routes, None, "command")
        .unwrap();
    assert_eq!(receipt.member_set(), "seat\u{1f}command");
    assert!(!ctx.effects_allowed());
    let gov = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let money = PlaneMoney::new(gov.clone(), Arc::new(Posted));
    let admitted = money
        .admit_existing(
            receipt.begin().unwrap(),
            Arc::from([]),
            super::super::super::money::FeeRefund::CallerStatus,
        )
        .unwrap();
    assert_eq!(admitted.charge().chain(), Some(&plan));
    assert_eq!(admitted.member_set(), "seat\u{1f}command");
    assert!(Arc::ptr_eq(
        admitted.registered_command().unwrap(),
        &command
    ));
    assert!(admitted.same_admission(&admitted.clone()));
    assert!(admitted.accepts_forward(&routes, None, Some("command")));
    assert!(!admitted.accepts_forward(&routes, None, Some("other")));
    assert!(!admitted.accepts_forward(&routes, Some("command"), Some("command")));
    let replacement = RequestRoutes::new("seat", Some(Arc::from("server")), None, None)
        .unwrap()
        .with_registrations(registrations)
        .unwrap();
    assert!(
        !admitted.accepts_forward(&replacement, None, Some("command")),
        "even identical definition Arcs cannot replace the request's frozen table"
    );
    let view = gov.admitted_view(&admitted).unwrap();
    assert_eq!(view.rate_headroom, Some(0.0));
    assert!(view
        .budgets
        .iter()
        .any(|b| b.member_set.as_deref() == Some("command")));
    assert!(view
        .budgets
        .iter()
        .all(|b| b.member_set.as_deref() != Some("other")));
    let (second, _lease2) = context_with_key(33, key.clone());
    let blocked = RequestAllocation::new(second.clone(), cost.clone(), 100)
        .unwrap()
        .registration(&routes, None, "command")
        .unwrap();
    assert!(money
        .admit_existing(
            blocked.begin().unwrap(),
            Arc::from([]),
            super::super::super::money::FeeRefund::CallerStatus,
        )
        .is_err());
    assert!(!second.effects_allowed());
    let (other, _lease3) = context_with_key(34, key);
    let receipt = RequestAllocation::new(other, cost, 100)
        .unwrap()
        .registration(&routes, None, "other")
        .unwrap();
    let other = money
        .admit_existing(
            receipt.begin().unwrap(),
            Arc::from([]),
            super::super::super::money::FeeRefund::CallerStatus,
        )
        .unwrap();
    assert!(!admitted.same_admission(&other));
    assert_eq!(
        gov.admitted_view(&other).unwrap().rate_headroom,
        Some(0.5),
        "the refused duplicate must not increment the original shared parent count"
    );
}

#[tokio::test]
async fn same_scalar_unit_and_same_command_do_not_alias_another_real_admission() {
    let command = definition("command", true);
    let first = CommandAdmissionFixture::new(command.clone()).await;
    let second = CommandAdmissionFixture::new(command).await;
    assert_eq!(first.request.unit(), second.request.unit());
    assert!(Arc::ptr_eq(&first.definition, &second.definition));
    assert!(!first.request.same_admission(&second.request));
    let retained = first.request.clone();
    first.request.context().retire();
    assert!(
        first.request.same_admission(&retained),
        "identity stays stable for terminal cleanup"
    );
    assert!(!retained.is_live());
}

/// Ordinary terminal receipt r2 (B1): startup rollback of a native ordinary admission records
/// intent only. It must not settle the original Open before the actual checkpoint R
/// acknowledgement, retire the original registration, or mint a second bill.
#[tokio::test]
async fn native_ordinary_startup_rollback_retains_the_original_open() {
    use crate::plane_driver::{EndPost, PlaneMoney};
    struct Posted;
    impl EndPost for Posted {
        fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
    }
    let cost = Arc::new(CostBasis::resolve_parts(None, 0, &Default::default()));
    let key = Arc::new(VirtualKey {
        id: "ordinary-rollback".into(),
        enabled: true,
        allowed_scopes: Some(vec![server_every()]),
        ..Default::default()
    });
    let routes = RequestRoutes::new("seat", Some(Arc::from("server")), None, None)
        .unwrap()
        .with_registrations(table(&[definition("command", true)]))
        .unwrap();
    let (ctx, _lease) = context_with_key(41, key);
    let receipt = RequestAllocation::new(ctx.clone(), cost, 100)
        .unwrap()
        .registration(&routes, None, "command")
        .unwrap();
    let gov = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let money = Arc::new(PlaneMoney::new(gov, Arc::new(Posted)));
    let process = crate::limits::process_admission::ProcessAdmission::new(0);
    let lease = process
        .try_enter(crate::limits::process_admission::AdmissionClass::Data)
        .unwrap();
    let slot = crate::plane_driver::port_billing::NativeOrdinaryTerminalSlot::reserve(
        &ctx,
        &lease.storage(),
    )
    .unwrap();
    let admitted = money
        .admit_existing_ordinary(
            receipt.begin().unwrap(),
            &slot,
            Arc::from([]),
            super::super::super::money::FeeRefund::CallerStatus,
        )
        .unwrap();
    assert_eq!(money.open_units(), 1);
    let rollback = money.admission_rollback(&admitted).unwrap();
    drop(rollback);
    assert_eq!(
        money.open_units(),
        1,
        "native ordinary startup rollback destroyed the original Open before its receipt"
    );
}

struct OrdinaryRig {
    money: Arc<crate::plane_driver::PlaneMoney>,
    gov: Arc<GovState>,
    admitted: AdmittedRequest,
    slot: Arc<crate::plane_driver::port_billing::NativeOrdinaryTerminalSlot>,
    _invocation: (InvocationContext, NativeInvocationAdmission),
    _lease: crate::limits::process_admission::RequestLease,
}

/// One actual native ordinary admission owned by its funded slot.
async fn ordinary_rig(unit: u64) -> OrdinaryRig {
    ordinary_rig_owned(unit).await
}

/// [`ordinary_rig`] (its fee-debt owner parameter went with the observer, D3).
async fn ordinary_rig_owned(unit: u64) -> OrdinaryRig {
    use crate::plane_driver::{EndPost, PlaneMoney};
    struct Posted;
    impl EndPost for Posted {
        fn checkpoint_facts(
            &self,
            _key: busbar_contract::caps::UnitKey,
            out: &mut Vec<u8>,
        ) -> bool {
            // Root audit facts are opaque to the kernel; supply a capture for signed custody.
            out.extend_from_slice(b"{}");
            true
        }
        fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
    }
    let cost = Arc::new(CostBasis::resolve_parts(None, 0, &Default::default()));
    let key = Arc::new(VirtualKey {
        id: "ordinary-terminal".into(),
        enabled: true,
        allowed_scopes: Some(vec![server_every()]),
        ..Default::default()
    });
    let routes = RequestRoutes::new("seat", Some(Arc::from("server")), None, None)
        .unwrap()
        .with_registrations(table(&[definition("command", true)]))
        .unwrap();
    let (ctx, owner) = context_with_key(unit, key);
    let receipt = RequestAllocation::new(ctx.clone(), cost, 100)
        .unwrap()
        .registration(&routes, None, "command")
        .unwrap();
    let gov = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let money = Arc::new(PlaneMoney::new(gov.clone(), Arc::new(Posted)));
    let process = crate::limits::process_admission::ProcessAdmission::new(0);
    let lease = process
        .try_enter(crate::limits::process_admission::AdmissionClass::Data)
        .unwrap();
    let slot = crate::plane_driver::port_billing::NativeOrdinaryTerminalSlot::reserve(
        &ctx,
        &lease.storage(),
    )
    .unwrap();
    let admitted = money
        .admit_existing_ordinary(
            receipt.begin().unwrap(),
            &slot,
            Arc::from([]),
            super::super::super::money::FeeRefund::CallerStatus,
        )
        .unwrap();
    OrdinaryRig {
        money,
        gov,
        admitted,
        slot,
        _invocation: (ctx, owner),
        _lease: lease,
    }
}

fn ended(status: u32) -> crate::plane_driver::UnitEnd {
    crate::plane_driver::UnitEnd {
        caller_status: status,
        cut: false,
        refused_unspent: false,
    }
}

fn unit_ctx(rig: &OrdinaryRig) -> crate::teller::UnitCtx {
    crate::teller::UnitCtx {
        call: busbar_contract::caps::CallId::UNBOUND,
        key: rig.admitted.unit(),
        origin: busbar_contract::caps::OriginKind::Client,
        session: None,
        generation: crate::registry::Generation::FIRST,
        admin_listener: false,
        kernel_verb_only: false,
    }
}

#[tokio::test]
async fn native_ordinary_refusal_releases_only_an_undialled_request() {
    use crate::plane_driver::MoneySeam;
    for dialled in [false, true] {
        let rig = ordinary_rig(61).await;
        let count = || {
            rig.gov.derived_bucket_usage_async(
                rig.admitted.cost(),
                &rig.admitted.key().id,
                crate::governance::WINDOW_TOTAL,
                true,
                rig.admitted.arrived(),
            )
        };
        assert_eq!(count().await.unwrap().requests, 1);
        if dialled {
            rig.money.dialled(&unit_ctx(&rig));
        }
        rig.slot
            .request_terminal(
                &rig.admitted,
                crate::plane_driver::UnitEnd {
                    refused_unspent: true,
                    ..ended(502)
                },
            )
            .unwrap();
        assert!(rig.money.drive_ordinary_terminal_cold(&rig.slot).unwrap());
        assert_eq!(count().await.unwrap().requests, u64::from(dialled));
    }
}

#[tokio::test]
async fn native_ordinary_terminal_carries_the_first_unread_reason() {
    use crate::plane_driver::MoneySeam;
    use busbar_contract::caps::ReasonCode;
    let rig = ordinary_rig(62).await;
    let ctx = unit_ctx(&rig);
    assert!(rig.money.unread(&ctx, ReasonCode::Unpriced));
    assert!(!rig.money.unread(&ctx, ReasonCode::ClientGone));
    rig.slot
        .request_terminal(&rig.admitted, ended(502))
        .unwrap();
    // The terminal's ONE tail (the unit end's) carries the first reason and no usage; a second
    // drive transfers nothing more (DEL6 D2: the tail replaces the signed custody checkpoint).
    let capture = crate::governance::batch::seam::capture();
    assert!(rig.money.drive_ordinary_terminal_cold(&rig.slot).unwrap());
    assert!(rig.money.drive_ordinary_terminal_cold(&rig.slot).unwrap());
    let built = capture.take();
    drop(capture);
    let mut terminal = built.iter();
    let tail = terminal
        .next()
        .unwrap()
        .tail
        .as_ref()
        .unwrap_or_else(|error| panic!("the terminal tail refused: {error}"));
    assert_eq!(tail.unread(), Some(ReasonCode::Unpriced.as_str()));
    assert!(tail
        .meters()
        .all(|(_, delta)| delta.usage_units.values().all(|n| n.is_zero())));
    assert!(terminal.next().is_none());
}

/// Explicit finish racing rollback destruction: the first valid intent is elected, the loser
/// cannot replace it, and only one original transfer and one receipt exist.
#[tokio::test]
async fn ordinary_finish_and_rollback_elect_one_original_transfer() {
    let rig = ordinary_rig(52).await;
    let rollback = rig.money.admission_rollback(&rig.admitted).unwrap();
    drop(rollback);
    assert_eq!(rig.money.open_units(), 1, "rollback recorded intent only");
    rig.slot
        .request_terminal(&rig.admitted, ended(200))
        .unwrap();
    assert!(rig.money.drive_ordinary_terminal_cold(&rig.slot).unwrap());
    assert_eq!(rig.money.open_units(), 0);
    assert!(
        rig.money.drive_ordinary_terminal_cold(&rig.slot).unwrap(),
        "a later drive observes the retained transfer"
    );
    assert!(
        !rig.money
            .settle_admitted(&rig.admitted, ended(200))
            .unwrap(),
        "the boolean path cannot settle a second time"
    );
    // One receipt: the commit of the batch holding the one transfer's tail confirms it.
    assert!(!rig.slot.checkpoint_confirmed(&rig.money).unwrap());
    assert!(rig.slot.mark_tail_committed());
    assert!(rig.slot.checkpoint_confirmed(&rig.money).unwrap());
}

/// The boolean settlement refuses a slot-owned Open instead of destroying it before receipt.
#[tokio::test]
async fn slot_owned_open_refuses_boolean_settlement() {
    let rig = ordinary_rig(53).await;
    assert!(rig
        .money
        .settle_admitted(&rig.admitted, ended(200))
        .is_err());
    rig.money.settle_end_as(rig.admitted.unit(), ended(200));
    assert_eq!(rig.money.open_units(), 1);
    assert!(!rig.money.drive_ordinary_terminal_cold(&rig.slot).unwrap());
}

/// Shutdown: dropping waiters and the money owner before the batch holding the tail commits never
/// confirms the receipt.
#[tokio::test]
async fn forced_teardown_cannot_confirm_an_ordinary_receipt() {
    let rig = ordinary_rig(54).await;
    rig.slot
        .request_terminal(&rig.admitted, ended(200))
        .unwrap();
    assert!(rig.money.drive_ordinary_terminal_cold(&rig.slot).unwrap());
    assert!(!rig.slot.checkpoint_confirmed(&rig.money).unwrap());
    assert!(
        !rig.slot.tail_committed(),
        "no batch committed the tail: the receipt stays unconfirmed"
    );
}

fn pool_scoped(id: &str, pools: &[&str]) -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: id.into(),
        enabled: true,
        allowed_scopes: Some(
            pools
                .iter()
                .map(|pool| busbar_contract::records::ScopeRef::of("pool", *pool))
                .collect(),
        ),
        ..Default::default()
    })
}

/// DES-NATIVE-ROUTE-CLASSES test 3 (#462, D2): root seats pass `scope_kind: None`. That
/// must not let a pool-scoped key walk another pool's members.
#[test]
fn undeclared_scope_kind_never_widens_a_scoped_key_walk() {
    let routes = catalog_routes_with(None);
    for (unit, selector) in [(41, "p"), (42, "q"), (43, "m")] {
        let (ctx, _lease) = context_with_key(unit, pool_scoped("scoped", &["p"]));
        let walk = RequestWalk::new(&ctx).unwrap();
        let resolved = allocation(ctx).forward(&routes, &walk, Some(selector));
        let widened = resolved
            .as_ref()
            .ok()
            .map(|receipt| receipt.member_grants().keys().cloned().collect::<Vec<_>>());
        assert_eq!(
            resolved.err(),
            Some(AdmissionError::Scope),
            "scope_kind None let a pool:p key walk {selector} with grants {widened:?}"
        );
    }
    // Guard: with no kind declared even a key granted `pool: ["*"]` reaches no walk, and a seat
    // that declares the kind admits that same key.
    let (ctx, _lease) = context(44);
    let walk = RequestWalk::new(&ctx).unwrap();
    assert_eq!(
        allocation(ctx).forward(&routes, &walk, Some("q")).err(),
        Some(AdmissionError::Scope)
    );
    let (ctx, _lease) = context(44);
    let walk = RequestWalk::new(&ctx).unwrap();
    assert!(allocation(ctx)
        .forward(&catalog_routes(), &walk, Some("q"))
        .is_ok());
}

/// Test 3, registration half: W_UPSTREAM is not admitted for a scoped key under `None`.
#[test]
fn undeclared_scope_kind_never_admits_a_scoped_key_registration() {
    let routes = RequestRoutes::new("seat", None, None, None)
        .unwrap()
        .with_registrations(table(&[definition("command", true)]))
        .unwrap();
    let (ctx, _lease) = context_with_key(45, pool_scoped("scoped", &["a"]));
    assert_eq!(
        allocation(ctx).registration(&routes, None, "command").err(),
        Some(AdmissionError::Scope),
        "scope_kind None admitted upstream `command` for a pool:a key"
    );
    // Guard: with no kind declared even a key granted every kind reaches no command, and a seat
    // that declares `server` admits that same key.
    let (ctx, _lease) = context(46);
    assert_eq!(
        allocation(ctx).registration(&routes, None, "command").err(),
        Some(AdmissionError::Scope)
    );
    let routes = RequestRoutes::new("seat", Some(Arc::from("server")), None, None)
        .unwrap()
        .with_registrations(table(&[definition("command", true)]))
        .unwrap();
    let (ctx, _lease) = context(46);
    assert!(allocation(ctx)
        .registration(&routes, None, "command")
        .is_ok());
}

/// A cost basis whose rate card prices `p` on plane `seat` (and nothing else there): the plane
/// writes a rate card, so a name it does not price is unpriced on it.
fn seat_priced() -> Arc<CostBasis> {
    let card = busbar_kernel_ledger::cost::compose_plane_rate_cards(
        None,
        &BTreeMap::from([(
            "seat".to_string(),
            BTreeMap::from([(
                "p".to_string(),
                crate::config::RateEntryCfg::of([(busbar_contract::test_units::UNIT_INPUT, 1)]),
            )]),
        )]),
    );
    Arc::new(CostBasis::resolve_parts(
        card.as_ref(),
        0,
        &Default::default(),
    ))
}

/// GUARD (passes before and after M5): a name no route holds stays not found (Route, 404) for a
/// key whose grant reaches it wherever 1.5.5's no_rate does not apply: a counted unit (priced at
/// nothing), a seat whose plane writes no rate card, and a seat that is not the fallback plane's
/// (a plane 1.5.5 never had; no golden shows it a no_rate).
#[test]
fn an_unheld_name_within_the_grant_stays_not_found_off_the_priced_charging_fallback_seat() {
    crate::tests::bind_llm_plane_as("seat");
    let routes = default_routes(&[]);
    let (ctx, _lease) = context_with_key(92, every_scope_key("every"));
    let walk = RequestWalk::new(&ctx).unwrap();
    assert_eq!(
        RequestAllocation::new(ctx, seat_priced(), 100)
            .unwrap()
            .counted()
            .forward(&routes, &walk, Some("nowhere"))
            .err(),
        Some(AdmissionError::Route),
        "a counted unit is priced at nothing: an unheld name is not found"
    );
    assert_eq!(
        named(&routes, 93, every_scope_key("every"), "nowhere"),
        Some(AdmissionError::Route),
        "a seat whose plane writes no rate card: an unheld name is not found"
    );
}

/// GUARD: [`an_unheld_name_within_the_grant_stays_not_found_off_the_priced_charging_fallback_seat`]
/// on a seat no fallback plane declares (no plane binding names `seat`): priced or not, an unheld
/// name the key may reach is not found.
#[test]
fn an_unheld_name_on_a_seat_that_is_not_the_fallback_plane_stays_not_found() {
    let routes = default_routes(&[]);
    let (ctx, _lease) = context_with_key(94, every_scope_key("every"));
    let walk = RequestWalk::new(&ctx).unwrap();
    assert_eq!(
        RequestAllocation::new(ctx, seat_priced(), 100)
            .unwrap()
            .forward(&routes, &walk, Some("nowhere"))
            .err(),
        Some(AdmissionError::Route),
        "a plane 1.5.5 never shipped keeps 404 for an unheld name"
    );
}

/// One selected-route rig: registration upstreams `a` and `b` walk as seat pool `seat`, and
/// the inventory maps `(pool, a)` and `(pool, b)` to exactly those members.
fn selected_rig(selected: &str) -> (RequestRoutes, Arc<SelectedResources>) {
    selected_rig_kind(selected, None)
}

fn selected_rig_kind(
    selected: &str,
    scope_kind: Option<Arc<str>>,
) -> (RequestRoutes, Arc<SelectedResources>) {
    use crate::resource_admission::{ForwardFact, FrozenRequest, ResourceFact, ResourceInventory};
    use crate::upstreams::Upstreams;
    use busbar_contract::records::ScopeRef;
    let upstreams = table(&[
        definition("a", false),
        definition("b", false),
        definition("command", true),
    ]);
    let registration = Arc::new(SeatMemberSet::of("seat", &upstreams).unwrap());
    let routes = RequestRoutes::new("seat", scope_kind, None, Some(registration))
        .unwrap()
        .with_registrations(Arc::clone(&upstreams))
        .unwrap();
    let fact = |value: &str, descriptor: u32| ResourceFact {
        scope: ScopeRef::of("pool", value),
        forwards: vec![ForwardFact {
            descriptor,
            member_set: "seat".into(),
            member: format!("seat{PLANE_LANE_SEP}{value}").into(),
            upstream: value.into(),
            wire_format: "".into(),
            wire_name: "".into(),
            method: "POST".into(),
            target: "/generate".into(),
        }],
    };
    let inventory = ResourceInventory::build(
        &Caller::for_test(Arc::from("seat"), KindCode::Plane),
        7,
        vec!["pool".into()],
        vec![fact("a", 1), fact("b", 2)],
        Arc::clone(&upstreams) as Arc<dyn Upstreams>,
        crate::plane_driver::port_egress::upstream_targets("seat", upstreams),
        1 << 20,
    )
    .unwrap();
    let mounted = crate::plane_driver::port_routes::Mounted {
        record: crate::auth::route_record::RouteRecord::stated(
            crate::auth::route_record::RouteClass::Data,
            crate::auth::route_record::Who::PRINCIPAL,
            crate::auth::route_record::Scope::selected(&["pool"]),
            crate::auth::route_record::Money::Unit,
        ),
        route: 3,
        methods: 4,
        flags: 0,
        auth: busbar_ports::plane::route_who::PRINCIPAL,
        effective: busbar_ports::plane::route_who::PRINCIPAL,
        pattern: "/requests".into(),
        catalog: false,
        resource_kinds: vec![Box::<str>::from("pool")].into(),
    };
    let mut wire = busbar_plugin_sdk::records::Reply::new();
    busbar_plugin_sdk::resource_admission::write_selection(
        &mut wire,
        &[busbar_plugin_sdk::resource_admission::Scope {
            kind: "pool",
            value: selected,
        }],
    )
    .unwrap();
    let request = FrozenRequest::new(
        crate::state::InvocationId::from_request_id(std::num::NonZeroU64::new(1).unwrap()),
        3,
        "POST".into(),
        "/requests".into(),
        "".into(),
        vec![],
        b"request".to_vec(),
    );
    let selected = inventory
        .select_wire(request, &mounted, wire.as_bytes())
        .unwrap();
    (routes, Arc::new(selected))
}

/// Test 3, green half (K2): a native keyed walk is granted the selected tuples' members only.
#[test]
fn a_selection_narrows_the_keyed_walk_to_the_selected_tuples() {
    let (routes, selected) = selected_rig("a");
    let (ctx, _lease) = context_with_key(47, pool_scoped("scoped", &["a"]));
    let walk = RequestWalk::new(&ctx).unwrap();
    let receipt = allocation(ctx)
        .with_selection(Arc::clone(&selected))
        .forward(&routes, &walk, None)
        .unwrap();
    assert_eq!(
        receipt.member_grants(),
        &crate::plane_driver::request_admission::MemberGrants::from([(
            "seat".into(),
            lanes(&["a"])
        )]),
        "the walk must not reach the unselected member b"
    );
    // The same selection never admits a key that does not hold it.
    let (ctx, _lease) = context_with_key(48, pool_scoped("other", &["b"]));
    let walk = RequestWalk::new(&ctx).unwrap();
    assert_eq!(
        allocation(ctx)
            .with_selection(selected)
            .forward(&routes, &walk, None)
            .err(),
        Some(AdmissionError::Scope)
    );
}

/// The `server: ["*"]` grant: every command registration of a seat that declares kind `server`.
fn server_every() -> busbar_contract::records::ScopeRef {
    busbar_contract::records::ScopeRef {
        kind: "server".into(),
        value: crate::plane_grants::grant::ALL_ITEMS.into(),
    }
}

fn server_scoped(id: &str, servers: &[&str]) -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: id.into(),
        enabled: true,
        allowed_scopes: Some(
            servers
                .iter()
                .map(|server| busbar_contract::records::ScopeRef {
                    kind: "server".into(),
                    value: (*server).into(),
                })
                .collect(),
        ),
        ..Default::default()
    })
}

/// PM ruling (2) on #462: a command is never a pool member, so the pool selection does not
/// decide it. The key's grant of the command's own kind does: an unrestricted key passes, a
/// key granted that command passes, a key scoped without it is refused.
#[test]
fn a_command_registration_is_judged_by_its_own_kind_not_the_pool_selection() {
    let (routes, selected) = selected_rig_kind("a", Some(Arc::from("server")));
    let (ctx, _lease) = context(49);
    assert!(
        allocation(ctx)
            .with_selection(Arc::clone(&selected))
            .registration(&routes, None, "command")
            .is_ok(),
        "a key granted every server reaches its configured command beside a pool selection"
    );
    for (unit, key, admitted) in [
        (51, server_scoped("granted", &["command"]), true),
        (52, server_scoped("other", &["elsewhere"]), false),
        (53, server_scoped("none", &[]), false),
    ] {
        let (ctx, _lease) = context_with_key(unit, key);
        let resolved = allocation(ctx)
            .with_selection(Arc::clone(&selected))
            .registration(&routes, None, "command");
        assert_eq!(resolved.is_ok(), admitted, "unit {unit}");
        if !admitted {
            assert_eq!(resolved.err(), Some(AdmissionError::Scope));
        }
    }
}

/// Section pools over registrations `m1`, `m2`: `p` is `member_granted`, `q` is ordinary.
fn section_routes(scope_kind: &str) -> RequestRoutes {
    let upstreams = table(&[definition("m1", false), definition("m2", false)]);
    let registration = Arc::new(SeatMemberSet::of("seat", &upstreams).unwrap());
    let pool = |member_granted: bool| SectionMemberSet {
        members: vec!["m1".into(), "m2".into()],
        fallback: None,
        member_granted,
    };
    RequestRoutes::new(
        "seat",
        Some(Arc::from(scope_kind)),
        None,
        Some(registration),
    )
    .unwrap()
    .with_registrations(upstreams)
    .unwrap()
    .with_section_member_sets(BTreeMap::from([
        ("p".to_owned(), pool(true)),
        ("q".to_owned(), pool(false)),
    ]))
    .unwrap()
}

fn lanes(members: &[&str]) -> std::sync::Arc<[busbar_contract::kept::Text]> {
    members
        .iter()
        .map(|member| format!("seat{PLANE_LANE_SEP}{member}").as_str().into())
        .collect()
}

/// DES-NATIVE-ROUTE-CLASSES test 32 (#108, R5): a member-granted pool passes on a granted
/// member, never on its own name, and the walk reaches only the granted members.
#[test]
fn member_granted_section_pool_walks_only_the_granted_members() {
    let routes = section_routes("pool");
    let walk_of = |unit: u64, key: Arc<VirtualKey>, selector: &str| {
        let (ctx, _lease) = context_with_key(unit, key);
        let walk = RequestWalk::new(&ctx).unwrap();
        allocation(ctx)
            .forward(&routes, &walk, Some(selector))
            .map(|receipt| receipt.member_grants().get(selector).cloned())
    };
    assert_eq!(
        walk_of(61, pool_scoped("member", &["m1"]), "p"),
        Ok(Some(lanes(&["m1"]))),
        "a key granting m1 reaches p, and only m1"
    );
    assert_eq!(
        walk_of(62, pool_scoped("name", &["p"]), "p"),
        Err(AdmissionError::Scope),
        "a member-granted pool's own name is no grant"
    );
    assert_eq!(
        walk_of(63, pool_scoped("ordinary", &["q"]), "q"),
        Ok(Some(lanes(&["m1", "m2"]))),
        "an ordinary pool's grant reaches all its members"
    );
}

/// Errata §2.3 R5, kind-generic (ZW-228): a member-granted set is gated on its members under any
/// declared scope kind, not only `pool`: a key granting member m1 of kind `server` reaches p on m1
/// alone, and p's own name is no grant. No kind is singled out.
#[test]
fn member_granted_gates_any_declared_kind_on_its_members() {
    let routes = section_routes("server");
    let walk_of = |unit: u64, key: Arc<VirtualKey>| {
        let (ctx, _lease) = context_with_key(unit, key);
        let walk = RequestWalk::new(&ctx).unwrap();
        allocation(ctx)
            .forward(&routes, &walk, Some("p"))
            .map(|receipt| receipt.member_grants().get("p").cloned())
    };
    assert_eq!(
        walk_of(64, server_scoped("member", &["m1"])),
        Ok(Some(lanes(&["m1"]))),
        "a key granting member m1 reaches p, and only m1"
    );
    assert_eq!(
        walk_of(65, server_scoped("name", &["p"])),
        Err(AdmissionError::Scope),
        "a member-granted set's own name is no grant"
    );
}

/// v1.6 `a_scope_local_unit_resolves_the_one_entry_the_grant_reaches_and_routes_nowhere`
/// (PROOF-093-F row 319), on the native seat: over the member-granted pool `p` (members m1, m2),
/// a key's walk reaches exactly the entries its grant names (one: only m1; both: m1 and m2), and a
/// key that reaches none is refused before any money (Scope, answered 403: the native refusal for
/// what the door answered NoDestination). A local (unrouted) unit, whatever the key reaches,
/// routes nowhere: no walk, no member granted, the seat's own empty lane.
#[test]
fn a_scope_local_unit_resolves_the_one_entry_the_grant_reaches_and_routes_nowhere() {
    let routes = section_routes("pool");
    type Reach<'a> = (&'a [&'a str], Result<&'a [&'a str], AdmissionError>);
    let reaches: [Reach<'_>; 3] = [
        (&["m1"][..], Ok(&["m1"][..])),
        (&["m1", "m2"][..], Ok(&["m1", "m2"][..])),
        (&[][..], Err(AdmissionError::Scope)),
    ];
    for (unit, (grant, expected)) in (70..).step_by(2).zip(reaches) {
        let (ctx, _lease) = context_with_key(unit, pool_scoped("reach", grant));
        let walk = RequestWalk::new(&ctx).unwrap();
        let walked = allocation(ctx)
            .forward(&routes, &walk, Some("p"))
            .map(|receipt| {
                assert_eq!(
                    receipt.member_grants().len(),
                    1,
                    "{grant:?}: the grant reaches the one walk it names"
                );
                receipt.member_grants().get("p").cloned()
            });
        assert_eq!(
            walked,
            expected.map(|members| Some(lanes(members))),
            "{grant:?}"
        );

        let (ctx, _lease) = context_with_key(unit + 1, pool_scoped("reach", grant));
        let local = allocation(ctx).local(&routes).unwrap();
        assert_eq!(local.domain(), &RequestDomain::Local, "{grant:?}");
        assert_eq!(
            local.member_set(),
            format!("seat{PLANE_LANE_SEP}"),
            "{grant:?}"
        );
        assert!(
            local.member_grants().is_empty(),
            "{grant:?}: a local unit is granted no member"
        );
        assert_eq!(
            local.walk_key(),
            None,
            "{grant:?}: a local unit routes nowhere"
        );
    }
}

/// SECURITY (v1.6 `an_unrelated_same_name_entry_keeps_its_primary_grant_boundary`, PROOF-093-F
/// row 427): a catalog model and an unrelated entry of the same name never share a grant. On one
/// seat the alias is refused before the routes are published; on two seats each name is judged in
/// its own seat's kind, so a key granted the catalog model `m` (kind `pool`) is not granted the
/// command registration `m` (kind `server`), and the reverse.
#[test]
fn an_unrelated_same_name_entry_keeps_its_primary_grant_boundary() {
    let unrelated = || table(&[definition("m", true)]);
    assert_eq!(
        catalog_routes().with_registrations(unrelated()).err(),
        Some(AdmissionError::Route),
        "an entry aliasing a catalog model on the same seat is refused"
    );
    let catalog = catalog_routes();
    let commands = RequestRoutes::new("seat", Some(Arc::from("server")), None, None)
        .unwrap()
        .with_registrations(unrelated())
        .unwrap();
    let granted = |kind: &str| {
        Arc::new(VirtualKey {
            id: format!("granted-{kind}-m"),
            enabled: true,
            allowed_scopes: Some(vec![busbar_contract::records::ScopeRef {
                kind: kind.into(),
                value: "m".into(),
            }]),
            ..Default::default()
        })
    };
    let model = |unit: u64, key: Arc<VirtualKey>| {
        let (ctx, _lease) = context_with_key(unit, key);
        let walk = RequestWalk::new(&ctx).unwrap();
        allocation(ctx)
            .forward(&catalog, &walk, Some("m"))
            .map(|receipt| receipt.domain().clone())
    };
    let command = |unit: u64, key: Arc<VirtualKey>| {
        let (ctx, _lease) = context_with_key(unit, key);
        allocation(ctx)
            .registration(&commands, None, "m")
            .map(|receipt| receipt.domain().clone())
    };
    assert_eq!(
        model(80, granted("pool")),
        Ok(RequestDomain::Named("m".into())),
        "the catalog model's own grant reaches it"
    );
    assert_eq!(
        command(81, granted("pool")),
        Err(AdmissionError::Scope),
        "the catalog model's grant is no grant of the same-named command"
    );
    assert_eq!(
        command(82, granted("server")),
        Ok(RequestDomain::Named("m".into())),
        "the command's own grant reaches it"
    );
    assert_eq!(
        model(83, granted("server")),
        Err(AdmissionError::Scope),
        "the command's grant is no grant of the same-named catalog model"
    );
}

/// RULING NO-DEFAULT-ROUTE-403-OR-404 (2026-11-24): a seat whose provider catalog holds several
/// walks (`p`, `q`, `m`), so none is its sole default, and whose registration walk `seat`
/// registers `members` (none: the seat has no configured default).
fn default_routes(members: &[&str]) -> RequestRoutes {
    let definitions: Vec<_> = members
        .iter()
        .map(|member| definition(member, false))
        .collect();
    let registration = Arc::new(SeatMemberSet::of("seat", &table(&definitions)).unwrap());
    RequestRoutes::new(
        "seat",
        Some(Arc::from("pool")),
        Some(catalog_plan()),
        Some(registration),
    )
    .unwrap()
}

fn unnamed(routes: &RequestRoutes, unit: u64, key: Arc<VirtualKey>) -> Option<AdmissionError> {
    let (ctx, _lease) = context_with_key(unit, key);
    let walk = RequestWalk::new(&ctx).unwrap();
    allocation(ctx).forward(routes, &walk, None).err()
}

fn named(
    routes: &RequestRoutes,
    unit: u64,
    key: Arc<VirtualKey>,
    selector: &str,
) -> Option<AdmissionError> {
    let (ctx, _lease) = context_with_key(unit, key);
    let walk = RequestWalk::new(&ctx).unwrap();
    allocation(ctx).forward(routes, &walk, Some(selector)).err()
}

/// The ruling: a verified caller that names nothing on a seat with no configured default has
/// asked for nothing that exists. The empty registration walk is no default, so the walk is
/// refused Route (404 `no_destination`, `port_admission::forward_refused`), never Scope (403
/// "your key does not have permission"), whatever the caller's grants (residual accepted: a
/// verified key holder can tell "no default configured" from "default not granted").
#[test]
fn an_unnamed_request_on_a_seat_with_no_default_is_no_destination() {
    let routes = default_routes(&[]);
    assert_eq!(
        unnamed(&routes, 71, every_scope_key("every")),
        Some(AdmissionError::Route),
        "a key granted everything: no default is no destination"
    );
    assert_eq!(
        unnamed(&routes, 72, pool_scoped("scoped", &["p"])),
        Some(AdmissionError::Route),
        "a scoped key: no default is no destination"
    );
    let bare = RequestRoutes::new(
        "seat",
        Some(Arc::from("pool")),
        None,
        Some(Arc::new(SeatMemberSet::of("seat", &table(&[])).unwrap())),
    )
    .unwrap();
    assert_eq!(
        unnamed(&bare, 73, every_scope_key("every")),
        Some(AdmissionError::Route),
        "a seat with no catalog and an empty registration walk has no default either"
    );
    let crate::plane_driver::port_session::SessionError::AdmissionRefused(refusal) =
        crate::plane_driver::port_admission::forward_refused(AdmissionError::Route)
    else {
        panic!("Route is answered to the caller");
    };
    assert_eq!(refusal.status, 404);
}

/// Binding (1): the no-destination answer is reachable only after the caller is verified. Two
/// doors stand before any route answer (404 or 403): a record with no verified principal is never
/// registered as a pre-money invocation, and a unit whose bound record holds no principal cannot
/// open the allocation a walk resolves through. The auth refusal comes first at both.
#[test]
fn an_unverified_caller_never_reaches_the_no_default_answer() {
    let core = Arc::new(KernelServices::new());
    let caller = Caller::for_test(Arc::from("seat"), KindCode::Plane);
    let _lease = core.admit_native_invocation(&caller).unwrap();
    assert!(
        !core.units().pre_admitted_for(
            74,
            &caller,
            UnitRecord {
                principal: None,
                depth: 0,
                delegate: None,
            }
        ),
        "an unverified record is never registered as a pre-money invocation"
    );
    core.units().admitted_for(
        74,
        &caller,
        UnitRecord {
            principal: None,
            depth: 0,
            delegate: None,
        },
    );
    let generation = Arc::new(ServingGeneration::try_new(core, Arc::new(NoChildren)).unwrap());
    let ctx = InvocationContext::new(generation, caller, 74).unwrap();
    let opened = RequestAllocation::new(
        ctx,
        Arc::new(CostBasis::resolve_parts(None, 0, &Default::default())),
        100,
    );
    assert_eq!(
        opened.err(),
        Some(AdmissionError::Principal),
        "an unverified unit opens no allocation, so no walk is resolved for it"
    );
}

/// Binding (2): a NAMED destination answers exactly as before the ruling, on the same seat with
/// no default: a held name the key is not granted is Scope (403), and the empty registration walk
/// named by its own name is Scope (403), as today. Only the unnamed request moved. A name no route
/// serves is Scope (403) to a key whose grant does not reach it (v1.5.5 `pool_authorized` ran
/// first: a key is never told whether a name it may not use exists) and Route (404) to a key whose
/// grant does.
#[test]
fn named_destinations_on_a_seat_with_no_default_answer_as_before() {
    let routes = default_routes(&[]);
    for (unit, selector, answer) in [
        (75, "nowhere", AdmissionError::Scope),
        (76, "q", AdmissionError::Scope),
        (77, "seat", AdmissionError::Scope),
    ] {
        assert_eq!(
            named(&routes, unit, pool_scoped("scoped", &["p"]), selector),
            Some(answer),
            "named {selector}"
        );
    }
    assert_eq!(
        named(&routes, 78, pool_scoped("scoped", &["p"]), "p"),
        None,
        "the granted walk still resolves"
    );
    assert_eq!(
        named(&routes, 84, every_scope_key("every"), "nowhere"),
        Some(AdmissionError::Route),
        "a name no route serves, asked by a key whose grant reaches it, is not found"
    );
}

/// Binding (3): a default that exists (the registration walk registers a member) but is not
/// granted to the caller stays Scope (403); the same default granted resolves.
#[test]
fn an_existing_default_not_granted_stays_scope() {
    let routes = default_routes(&["m1"]);
    assert_eq!(
        unnamed(&routes, 79, pool_scoped("scoped", &["p"])),
        Some(AdmissionError::Scope),
        "an existing default the key is not granted"
    );
    assert_eq!(
        unnamed(&routes, 80, pool_scoped("holder", &["seat"])),
        None,
        "the existing default, granted, resolves"
    );
    assert_eq!(unnamed(&routes, 81, every_scope_key("every")), None);
}

/// ONE-PATH Route: one walk over registered members (ARCH-PLAN E10).
#[path = "one_walk.rs"]
mod one_walk;

/// M10 SW-A1: the cold-path native ordinary terminal against today's checkpoint (dark until SW).
#[path = "native_ordinary_cold_tests.rs"]
mod native_ordinary_cold_tests;

/// M5 (v1.5.5 `governance_guard`'s all-or-nothing pricing arm, ingress/mod.rs:376-390): on the
/// fallback plane's seat (the one plane 1.5.5 shipped), a charging unit whose key's grant reaches
/// a name no route holds, under a rate card that prices nothing by it, is `NoRate` (400), never
/// not found.
#[test]
fn an_unheld_name_within_the_grant_on_a_priced_charging_fallback_seat_is_no_rate() {
    crate::tests::bind_llm_plane_as("seat");
    let routes = default_routes(&[]);
    let (ctx, _lease) = context_with_key(85, every_scope_key("every"));
    let walk = RequestWalk::new(&ctx).unwrap();
    let answered = RequestAllocation::new(ctx, seat_priced(), 100)
        .unwrap()
        .forward(&routes, &walk, Some("nowhere"))
        .err();
    // Read by its name, so this test builds before the refusal exists (red-proof).
    assert_eq!(
        format!("{answered:?}"),
        "Some(NoRate)",
        "an unpriced name the key may reach, under the seat's rate card, is no_rate"
    );
}

/// M5: the grant judgement on a name no route holds agrees with the walk's own judgement of a
/// held name, for the same key. A key the name is outside of (a listed grant, or a resource
/// selection, which grants only its selected tuples) is answered Scope for a withheld known name
/// and for an unknown one alike, so the answer never tells which names exist; a key whose grant
/// reaches every name (`["*"]`) resolves a known name and is not found on an unknown one.
#[test]
fn an_unknown_name_and_a_withheld_known_one_get_the_same_scope_answer() {
    let (routes, selected) = selected_rig("a");
    for (unit, selector) in [(86, "b"), (87, "nowhere")] {
        let (ctx, _lease) = context_with_key(unit, pool_scoped("scoped", &["a"]));
        let walk = RequestWalk::new(&ctx).unwrap();
        assert_eq!(
            allocation(ctx)
                .with_selection(Arc::clone(&selected))
                .forward(&routes, &walk, Some(selector))
                .err(),
            Some(AdmissionError::Scope),
            "a selection-scoped key naming {selector}"
        );
    }
    let routes = default_routes(&[]);
    for (unit, selector) in [(88, "q"), (89, "nowhere")] {
        assert_eq!(
            named(&routes, unit, pool_scoped("listed", &["p"]), selector),
            Some(AdmissionError::Scope),
            "a listed key naming {selector}"
        );
    }
    assert_eq!(
        named(&routes, 90, every_scope_key("every"), "p"),
        None,
        "a key granted every pool resolves a known name"
    );
    assert_eq!(
        named(&routes, 91, every_scope_key("every"), "nowhere"),
        Some(AdmissionError::Route),
        "a key granted every pool is told an unknown name is not found"
    );
}

// ---- PD-LIM2TA: a resource inventory's kind bound (MAX_KINDS) at and over its boundary ----

/// Build an inventory declaring `kinds` resource kinds (`pool` and `k1`..), with one `pool` fact.
fn lim_inventory_with_kinds(
    kinds: usize,
) -> Result<
    Arc<crate::resource_admission::ResourceInventory>,
    crate::resource_admission::ResourceError,
> {
    use crate::resource_admission::{ForwardFact, ResourceFact, ResourceInventory};
    use crate::upstreams::Upstreams;
    use busbar_contract::records::ScopeRef;
    let upstreams = table(&[definition("a", false)]);
    let mut declared: Vec<Box<str>> = vec!["pool".into()];
    declared.extend((1..kinds).map(|i| Box::<str>::from(format!("k{i}"))));
    let fact = ResourceFact {
        scope: ScopeRef::of("pool", "a"),
        forwards: vec![ForwardFact {
            descriptor: 1,
            member_set: "seat".into(),
            member: format!("seat{PLANE_LANE_SEP}a").into(),
            upstream: "a".into(),
            wire_format: "".into(),
            wire_name: "".into(),
            method: "POST".into(),
            target: "/generate".into(),
        }],
    };
    ResourceInventory::build(
        &Caller::for_test(Arc::from("seat"), KindCode::Plane),
        7,
        declared,
        vec![fact],
        Arc::clone(&upstreams) as Arc<dyn Upstreams>,
        crate::plane_driver::port_egress::upstream_targets("seat", upstreams),
        1 << 20,
    )
}

#[test]
fn lim_max_kinds_at_limit_accepted() {
    assert!(
        lim_inventory_with_kinds(crate::resource_admission::MAX_KINDS).is_ok(),
        "an inventory declaring MAX_KINDS kinds is built"
    );
}

#[test]
fn lim_max_kinds_over_limit_refused() {
    assert!(
        matches!(
            lim_inventory_with_kinds(crate::resource_admission::MAX_KINDS + 1),
            Err(crate::resource_admission::ResourceError::Limit)
        ),
        "an inventory declaring one kind more than MAX_KINDS is refused"
    );
}

/// One ordinary section pool `q` over registrations `m1`, `m2` (the failover pool of
/// docs/circuit-breaker.md "The failover pools"), on a seat whose scope kind is `pool`.
fn failover_routes() -> RequestRoutes {
    let upstreams = table(&[definition("m1", false), definition("m2", false)]);
    let registration = Arc::new(SeatMemberSet::of("seat", &upstreams).unwrap());
    RequestRoutes::new("seat", Some(Arc::from("pool")), None, Some(registration))
        .unwrap()
        .with_registrations(upstreams)
        .unwrap()
        .with_section_member_sets(BTreeMap::from([(
            "q".to_owned(),
            SectionMemberSet {
                members: vec!["m1".into(), "m2".into()],
                fallback: None,
                member_granted: false,
            },
        )]))
        .unwrap()
}

/// XC-F10 (PROM-8db2bf1f, docs/circuit-breaker.md "The failover pools"): a plane pins the member
/// a call names (W_UPSTREAM). When that member sits in a section pool the key's grants already
/// admit, the call walks that pool, so a twin can take it; a key the pool does not admit keeps
/// the one-member walk, so a pin never widens what a key reaches.
#[test]
fn a_pinned_member_walks_its_failover_pool_only_when_the_key_reaches_the_pool() {
    let routes = failover_routes();
    let walk_of = |unit: u64, key: Arc<VirtualKey>, selector: &str| {
        let (ctx, _lease) = context_with_key(unit, key);
        let walk = RequestWalk::new(&ctx).unwrap();
        allocation(ctx)
            .forward(&routes, &walk, Some(selector))
            .map(|receipt| {
                (
                    receipt.walk_key().map(str::to_owned),
                    receipt.member_grants().get("q").cloned(),
                )
            })
    };
    assert_eq!(
        walk_of(191, pool_scoped("pooled", &["m1", "q"]), "m1"),
        Ok((Some("q".to_owned()), Some(lanes(&["m1", "m2"])))),
        "a key granted m1 and its pool q walks q when it pins m1"
    );
    let alone = walk_of(193, pool_scoped("alone", &["m1"]), "m1");
    assert!(
        alone.is_ok(),
        "a key granted m1 alone still reaches m1: {alone:?}"
    );
    assert_ne!(
        alone.map(|(walk, _)| walk),
        Ok(Some("q".to_owned())),
        "a key the pool does not admit keeps the one-member walk"
    );
}

/// XC-F10 x HOOKS-ATTACH, end to end (L2 LOW on bfc2a31300). A member pinned on its own
/// (W_UPSTREAM `m1`) is admitted over its failover pool `q` by the request routes
/// (`RequestRoutes::failover_pool`). The seat's hooks, captured over the same section pools those
/// routes walk, then select the pool's walk under the pinned member and run the list every member
/// of `q` shares. A W_UPSTREAM outside the pool is refused on that walk, and a pool whose fallback
/// pool's members attach another list is refused at load (BUSBAR-3112).
#[tokio::test]
async fn a_pinned_twin_admitted_over_its_pool_runs_the_pools_shared_hooks_end_to_end() {
    use crate::config::grammar::{Item, ItemKind, Standing};
    use crate::plane_driver::native_hook_bindings::{Inputs, OpenedHook};
    use busbar_plugin_sdk::kinds::hook::hook::POINT_ROUTE;
    struct Gate;
    impl busbar_ports::hook::HookPort for Gate {
        fn points(&self) -> u32 {
            1 << POINT_ROUTE
        }
        fn facts(&self) -> u64 {
            0
        }
        fn on<'a>(
            &'a self,
            _: busbar_ports::CallCx,
            _: u32,
            _: &'a busbar_ports::hook::HookView<'a>,
        ) -> busbar_ports::hook::HookCall<'a> {
            panic!("selecting a call's hooks never calls one")
        }
    }
    // The seat's configuration as the boot reads it: servers m1, m2 (the twins of `q`) attach
    // [fs], m3 attaches [odd]; `guard` is the global gate.
    let grammar = crate::config::Grammar::new(Default::default(), Default::default(), Vec::new())
        .with_items(vec![Item {
            kind: ItemKind::Section,
            name: "seat".to_owned(),
            module: "plane-seat".to_owned(),
            image: "linked".to_owned(),
            standing: Standing::Counts,
        }])
        .with_section_keys([("rk".to_owned(), "seat".to_owned())])
        .with_registration_paths([("seat".to_owned(), vec!["/servers/*".to_owned()])]);
    let deploy = crate::config::deploy_from_yaml_str(
        "rk:\n  servers:\n    \
         m1: { target: \"https://m1.example\", hooks: [fs] }\n    \
         m2: { target: \"https://m2.example\", hooks: [fs] }\n    \
         m3: { target: \"https://m3.example\", hooks: [odd] }\n\
         providers: {}\n",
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
    let gate: crate::config::HookCfg = busbar_contract::json::parse_str(
        r#"{"kind":"gate","module":"image","timeout_ms":37,"on_error":"reject"}"#,
    )
    .unwrap();
    for name in ["guard", "fs", "odd"] {
        cfg.hooks.insert(name.into(), gate.clone());
    }
    cfg.global_hooks = vec!["guard".into()];
    let pools_of = |routes: &RequestRoutes| {
        routes
            .section_member_sets
            .iter()
            .map(|(name, set)| (name.clone(), set.members.clone(), set.fallback.clone()))
            .collect::<Vec<_>>()
    };
    let capture = || {
        Inputs::capture_walking(&cfg, "seat".into(), Some("seat".into()), None)
            .unwrap_or_else(|why| panic!("the seat captures: {why}"))
    };

    // 1. The pinned twin is admitted over its pool, and its hooks are the pool's shared list.
    let routes = failover_routes();
    let (ctx, _lease) = context_with_key(195, pool_scoped("pooled", &["m1", "q"]));
    let walk = RequestWalk::new(&ctx).unwrap();
    let receipt = allocation(ctx)
        .forward(&routes, &walk, Some("m1"))
        .expect("the pinned twin is admitted over its pool");
    let walked = receipt
        .walk_key()
        .expect("the receipt names its walk")
        .to_owned();
    assert_eq!(walked, "q", "the pin walks its failover pool");
    let mut inputs = capture();
    let pools = pools_of(&routes);
    inputs
        .walk_section_member_sets(pools.iter().map(|(name, members, fallback)| {
            (name.as_str(), members.as_slice(), fallback.as_deref())
        }))
        .expect("q's twins attach one list");
    let ports = ["guard", "fs", "odd"]
        .into_iter()
        .map(|name| {
            (
                name.to_owned(),
                OpenedHook {
                    port: Arc::new(Gate),
                    image: Arc::from("image"),
                    words: Vec::new(),
                    timeout: std::time::Duration::from_millis(89),
                },
            )
        })
        .collect::<BTreeMap<_, _>>();
    let governance = Arc::new(
        crate::governance::GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let bound = inputs
        .bind(
            vec![17],
            &ports,
            &BTreeMap::new(),
            governance,
            Arc::new(CostBasis::resolve_parts(None, 0, &Default::default())),
            Arc::new(crate::audit::amend::NodeAmendments::new()),
        )
        .unwrap_or_else(|why| panic!("the seat binds: {why}"));
    let gates = |member_set: &str, container: &str| {
        bound
            .select(&crate::plane_driver::port_hooks::Selection {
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
                selected
                    .gates
                    .iter()
                    .map(|call| call.name.to_string())
                    .collect::<Vec<_>>()
            })
            .map_err(str::to_owned)
    };
    // The hook scope a FORWARD pinning `seat\x1fm1` states (`port_egress` hook_scope): the walk its
    // receipt names, and the pinned member's operator name.
    let pinned = std::str::from_utf8(crate::plane_driver::port_egress::operator_name(
        "seat\u{1f}m1".as_bytes(),
    ))
    .unwrap();
    assert_eq!(
        gates(&walked, pinned),
        Ok(vec!["guard".to_owned(), "fs".to_owned()]),
        "the pinned twin over its pool runs the global gate and the twins' shared list"
    );

    // 3. A W_UPSTREAM outside the pool is refused on the pool's walk.
    assert!(
        gates(&walked, "m3").is_err(),
        "a member outside the pool is refused on its walk"
    );

    // 2. A pool falling back to a pool whose members attach another list is refused at load.
    let upstreams = table(&[
        definition("m1", false),
        definition("m2", false),
        definition("m3", false),
    ]);
    let registration = Arc::new(SeatMemberSet::of("seat", &upstreams).unwrap());
    let chained = RequestRoutes::new("seat", Some(Arc::from("pool")), None, Some(registration))
        .unwrap()
        .with_registrations(upstreams)
        .unwrap()
        .with_section_member_sets(BTreeMap::from([
            (
                "q".to_owned(),
                SectionMemberSet {
                    members: vec!["m1".into(), "m2".into()],
                    fallback: Some("r".into()),
                    member_granted: false,
                },
            ),
            (
                "r".to_owned(),
                SectionMemberSet {
                    members: vec!["m3".into()],
                    fallback: None,
                    member_granted: false,
                },
            ),
        ]))
        .unwrap();
    let chained_pools = pools_of(&chained);
    let refused = capture()
        .walk_section_member_sets(chained_pools.iter().map(|(name, members, fallback)| {
            (name.as_str(), members.as_slice(), fallback.as_deref())
        }))
        .expect_err("a pool whose fallback's members attach another list is refused");
    assert!(
        refused.contains("BUSBAR-3112") && refused.contains("`q`"),
        "{refused}"
    );
}
