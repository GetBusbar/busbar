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

#[derive(Default)]
struct KeptRecovery(std::sync::Mutex<Vec<crate::governance::recovery::RecoveryEvent>>);

#[async_trait::async_trait]
impl crate::governance::recovery::RecoverySink for KeptRecovery {
    async fn persist(
        &self,
        event: &crate::governance::recovery::RecoveryEvent,
    ) -> Result<(), crate::governance::recovery::RecoveryError> {
        let mut held = self.0.lock().unwrap();
        if !held.contains(event) {
            held.push(event.clone());
        }
        Ok(())
    }
    async fn replay(
        &self,
    ) -> Result<
        Vec<crate::governance::recovery::RecoveryEvent>,
        crate::governance::recovery::RecoveryError,
    > {
        Ok(self.0.lock().unwrap().clone())
    }
}

struct OrdinaryRig {
    money: Arc<crate::plane_driver::PlaneMoney>,
    gov: Arc<GovState>,
    sink: Arc<crate::governance::unit_checkpoint_store::fixture::Audit>,
    admitted: AdmittedRequest,
    slot: Arc<crate::plane_driver::port_billing::NativeOrdinaryTerminalSlot>,
    _invocation: (InvocationContext, NativeInvocationAdmission),
    _lease: crate::limits::process_admission::RequestLease,
}

/// One actual native ordinary admission owned by its funded slot, over durable unit custody.
async fn ordinary_rig(unit: u64) -> OrdinaryRig {
    ordinary_rig_owned(unit, None).await
}

/// [`ordinary_rig`] whose GovState is built with `fee_owner` as its fee-debt observer owner.
async fn ordinary_rig_owned(
    unit: u64,
    fee_owner: Option<std::sync::Weak<dyn crate::governance::fee_debt::FeeDebtAssociate>>,
) -> OrdinaryRig {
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
    let gov = GovState::new_with_core(crate::real_store::core().await, None, None)
        .await
        .unwrap();
    let gov = Arc::new(match fee_owner {
        Some(owner) => gov.with_fee_debt_owner(owner),
        None => gov,
    });
    gov.attach_recovery_sink(Arc::new(KeptRecovery::default()))
        .await
        .unwrap();
    let fixture = crate::governance::unit_checkpoint_store::fixture::fixture().await;
    gov.attach_unit_checkpoint_sink(fixture.sink).await.unwrap();
    let sink = fixture.audit;
    assert!(gov.unit_checkpoints_enabled());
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
        sink,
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
        assert!(rig.money.drive_ordinary_terminal(&rig.slot).unwrap());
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
    assert!(rig.money.drive_ordinary_terminal(&rig.slot).unwrap());
    assert!(rig.money.drive_ordinary_terminal(&rig.slot).unwrap());
    rig.gov.flush_unit_checkpoints().await.unwrap();
    let signed = rig.sink.attempted.lock().unwrap();
    let mut terminal = signed.iter().filter(|snapshot| snapshot.ended);
    let snapshot = terminal.next().unwrap();
    assert_eq!(
        snapshot.unread.as_deref(),
        Some(ReasonCode::Unpriced.as_str())
    );
    assert!(snapshot.units.is_empty());
    assert!(terminal.next().is_none());
}

#[tokio::test]
async fn native_ordinary_reports_fee_storage_exhaustion_before_admission() {
    use crate::limits::process_admission::{AdmissionClass, ProcessAdmission};
    use crate::plane_driver::port_billing::NativeOrdinaryTerminalSlot;
    use crate::plane_driver::{FeeRefund, NativeAdmissionError};

    let rig = ordinary_rig(63).await;
    let (ctx, _owner) = context(64);
    let routes = RequestRoutes::new("seat", None, None, None).unwrap();
    let receipt = allocation(ctx.clone()).local(&routes).unwrap();
    let process = ProcessAdmission::with_limits(0, 65536, 0);
    let storage = process.connection_storage(AdmissionClass::Data);
    let slot = NativeOrdinaryTerminalSlot::reserve(&ctx, &storage).unwrap();
    let _held = storage.try_reserve(65536 - process.used().0).unwrap();
    let result = rig.money.admit_existing_ordinary(
        receipt.begin().unwrap(),
        &slot,
        Arc::from([]),
        FeeRefund::CallerStatus,
    );
    assert!(matches!(result, Err(NativeAdmissionError::StorageCapacity)));
    assert!(slot.admitted().is_none());
    assert_eq!(rig.money.open_units(), 1);
}

/// Held R: the transfer removes Open, but nothing confirms until the actual original sink
/// acknowledges removal. A failed R retains the same pending owner; the pulse retry confirms.
#[tokio::test]
async fn ordinary_receipt_waits_for_the_original_r_acknowledgement() {
    let rig = ordinary_rig(51).await;
    rig.sink
        .refuse_remove
        .store(true, std::sync::atomic::Ordering::SeqCst);
    rig.slot
        .request_terminal(&rig.admitted, ended(200))
        .unwrap();
    assert!(rig.money.drive_ordinary_terminal(&rig.slot).unwrap());
    assert_eq!(rig.money.open_units(), 0);
    assert!(!rig.slot.checkpoint_confirmed(&rig.money).unwrap());
    assert!(rig.gov.flush_unit_checkpoints().await.is_err());
    assert!(
        !rig.slot.checkpoint_confirmed(&rig.money).unwrap(),
        "a failed R acknowledgement cannot confirm the original receipt"
    );
    assert_eq!(
        rig.sink.confirmed.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
    rig.sink
        .refuse_remove
        .store(false, std::sync::atomic::Ordering::SeqCst);
    rig.gov.flush_unit_checkpoints().await.unwrap();
    assert!(rig.slot.checkpoint_confirmed(&rig.money).unwrap());
    assert_eq!(
        rig.sink.confirmed.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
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
    assert!(rig.money.drive_ordinary_terminal(&rig.slot).unwrap());
    assert_eq!(rig.money.open_units(), 0);
    assert!(
        rig.money.drive_ordinary_terminal(&rig.slot).unwrap(),
        "a later drive observes the retained transfer"
    );
    assert!(
        !rig.money
            .settle_admitted(&rig.admitted, ended(200))
            .unwrap(),
        "the boolean path cannot settle a second time"
    );
    rig.gov.flush_unit_checkpoints().await.unwrap();
    assert!(rig.slot.checkpoint_confirmed(&rig.money).unwrap());
    assert_eq!(
        rig.sink.confirmed.load(std::sync::atomic::Ordering::SeqCst),
        1
    );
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
    assert!(!rig.money.drive_ordinary_terminal(&rig.slot).unwrap());
}

/// Shutdown: dropping waiters and the money owner without a flush never confirms the receipt;
/// the original pending checkpoint entry remains for drain.
#[tokio::test]
async fn forced_teardown_cannot_confirm_an_ordinary_receipt() {
    let rig = ordinary_rig(54).await;
    rig.slot
        .request_terminal(&rig.admitted, ended(200))
        .unwrap();
    assert!(rig.money.drive_ordinary_terminal(&rig.slot).unwrap());
    assert!(!rig.slot.checkpoint_confirmed(&rig.money).unwrap());
    assert_eq!(
        rig.sink.confirmed.load(std::sync::atomic::Ordering::SeqCst),
        0
    );
}

/// FEE-DEBT r1 source-first regression: after the hot refund and the ordinary checkpoint's
/// actual R acknowledgement, the original fee-budget Store operation has not been
/// acknowledged (no budget flush ran). The native fee join must remain unresolved;
/// FeeState.completed alone only proves the hot mutations finished.
#[tokio::test]
async fn native_fee_join_waits_for_the_original_fee_store_operation() {
    let rig = ordinary_rig(55).await;
    rig.slot
        .request_terminal(&rig.admitted, ended(502))
        .unwrap();
    assert!(rig.money.drive_ordinary_terminal(&rig.slot).unwrap());
    rig.gov.flush_unit_checkpoints().await.unwrap();
    assert!(rig.slot.checkpoint_confirmed(&rig.money).unwrap());
    assert!(
        !rig.slot.fee_join_complete(),
        "the fee join completed before the original fee-budget Store operation was Applied"
    );
}

/// Stale flush: the pending entry changes while its flushed snapshot is at the sink. The
/// successful R for the old snapshot cannot confirm the receipt; the retained entry's own
/// later flush confirms it once.
#[tokio::test]
async fn a_stale_flush_cannot_confirm_a_changed_ordinary_entry() {
    let rig = ordinary_rig(56).await;
    *rig.sink.stale.lock().unwrap() = Some(Arc::downgrade(&rig.gov));
    rig.slot
        .request_terminal(&rig.admitted, ended(200))
        .unwrap();
    assert!(rig.money.drive_ordinary_terminal(&rig.slot).unwrap());
    use std::sync::atomic::Ordering;

    let acknowledgements = rig.sink.confirmed.load(Ordering::SeqCst);
    let refusal = rig
        .gov
        .flush_unit_checkpoints()
        .await
        .expect_err("the sink acknowledgement must be rejected for a changed snapshot");
    assert_eq!(
        refusal.0.as_ref(),
        "ordinary checkpoint R acknowledged a different original source"
    );
    assert_eq!(
        rig.sink.confirmed.load(Ordering::SeqCst),
        acknowledgements + 1
    );
    assert!(
        !rig.slot.checkpoint_confirmed(&rig.money).unwrap(),
        "a stale R acknowledged a changed original entry"
    );
    rig.gov.flush_unit_checkpoints().await.unwrap();
    assert_eq!(
        rig.sink.confirmed.load(Ordering::SeqCst),
        acknowledgements + 2
    );
    assert!(rig.slot.checkpoint_confirmed(&rig.money).unwrap());
}

/// FEE-DEBT r1 through the actual flusher: the original charge and refund net to zero inside
/// one finite capture, so the honest result is CancelledBeforeSend, never Applied.
#[tokio::test]
async fn a_refunded_native_fee_settles_through_the_original_flusher() {
    // The trusted observer owner (the Node book in production) offers captures to the slot. It is
    // given to the GovState when the GovState is built; the slot it holds is the rig's, which
    // the rig builds over that GovState, so the double learns it after the rig is built.
    struct SlotOwner(
        std::sync::Mutex<
            Option<Arc<crate::plane_driver::port_billing::NativeOrdinaryTerminalSlot>>,
        >,
    );
    impl crate::governance::fee_debt::FeeDebtAssociate for SlotOwner {
        fn associate(
            &self,
            capture: &Arc<crate::governance::fee_debt::FeeCapture>,
            _: crate::governance::fee_debt::FeeCursor,
        ) -> crate::governance::fee_debt::FeeAssociation {
            if let Some(slot) = self.0.lock().unwrap().as_ref() {
                slot.offer_fee_capture(capture);
            }
            crate::governance::fee_debt::FeeAssociation::Complete
        }
    }
    let slot_owner = Arc::new(SlotOwner(std::sync::Mutex::new(None)));
    let owner: Arc<dyn crate::governance::fee_debt::FeeDebtAssociate> = slot_owner.clone();
    let rig = ordinary_rig_owned(57, Some(Arc::downgrade(&owner))).await;
    *slot_owner.0.lock().unwrap() = Some(rig.slot.clone());
    rig.slot
        .request_terminal(&rig.admitted, ended(502))
        .unwrap();
    assert!(rig.money.drive_ordinary_terminal(&rig.slot).unwrap());
    rig.gov.flush_unit_checkpoints().await.unwrap();
    assert!(!rig.slot.fee_join_complete());
    rig.gov.flush_budgets_final().await;
    match rig.slot.fee_status() {
        Some(crate::governance::fee_debt::FeeDebtStatus::Complete(receipt)) => {
            assert_eq!(receipt.applied + receipt.cancelled_before_send, 1);
        }
        other => panic!("original fee debt not resolved by the flusher: {other:?}"),
    }
    assert!(rig.slot.fee_join_complete());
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
    let mut wire = busbar_plugin_abi::records::Reply::new();
    busbar_plugin_abi::resource_admission::write_selection(
        &mut wire,
        &[busbar_plugin_abi::resource_admission::Scope {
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

/// PM ruling (1) on #462: the admitted request keeps its selection, and the current-key
/// re-check fails closed once the key no longer holds it.
#[test]
fn a_key_narrowed_after_admission_loses_the_selected_walk() {
    use crate::governance::GovState;
    use crate::plane_driver::{EndPost, PlaneMoney};
    struct Posted;
    impl EndPost for Posted {
        fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
    }
    let (routes, selected) = selected_rig("a");
    let (ctx, _lease) = context_with_key(54, pool_scoped("scoped", &["a"]));
    let walk = RequestWalk::new(&ctx).unwrap();
    let receipt = allocation(ctx)
        .with_selection(selected)
        .forward(&routes, &walk, None)
        .unwrap();
    let store = futures::executor::block_on(crate::real_store::core());
    let gov =
        Arc::new(futures::executor::block_on(GovState::new_with_core(store, None, None)).unwrap());
    let money = PlaneMoney::new(gov, Arc::new(Posted));
    let admitted = money
        .admit_existing(
            receipt.begin().unwrap(),
            Arc::from([]),
            crate::plane_driver::money::FeeRefund::CallerStatus,
        )
        .unwrap();
    let member = format!("seat{PLANE_LANE_SEP}a");
    assert!(routes.allows_current_pair(&admitted, admitted.key(), "seat", &member));
    for narrowed in [pool_scoped("scoped", &["b"]), pool_scoped("scoped", &[])] {
        assert!(
            !routes.allows_current_pair(&admitted, &narrowed, "seat", &member),
            "a key narrowed to {:?} kept the selected walk",
            narrowed.allowed_scopes
        );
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

/// Test 32, current half: the current-key re-check uses the same R5 rule, so a key narrowed
/// from m1 to m2 loses m1.
#[test]
fn a_narrowed_member_grant_loses_the_member_on_the_current_check() {
    use crate::governance::GovState;
    use crate::plane_driver::{EndPost, PlaneMoney};
    struct Posted;
    impl EndPost for Posted {
        fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
    }
    let routes = section_routes("pool");
    let (ctx, _lease) = context_with_key(66, pool_scoped("member", &["m1"]));
    let walk = RequestWalk::new(&ctx).unwrap();
    let receipt = allocation(ctx).forward(&routes, &walk, Some("p")).unwrap();
    let store = futures::executor::block_on(crate::real_store::core());
    let gov =
        Arc::new(futures::executor::block_on(GovState::new_with_core(store, None, None)).unwrap());
    let money = PlaneMoney::new(gov, Arc::new(Posted));
    let admitted = money
        .admit_existing(
            receipt.begin().unwrap(),
            Arc::from([]),
            crate::plane_driver::money::FeeRefund::CallerStatus,
        )
        .unwrap();
    let m1 = format!("seat{PLANE_LANE_SEP}m1");
    assert!(routes.allows_current_pair(&admitted, admitted.key(), "p", &m1));
    assert!(!routes.allows_current_pair(&admitted, &pool_scoped("member", &["m2"]), "p", &m1));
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
/// no default: a name no route serves is Route (404), a held name the key is not granted is Scope
/// (403), and the empty registration walk named by its own name is Scope (403), as today. Only
/// the unnamed request moved.
#[test]
fn named_destinations_on_a_seat_with_no_default_answer_as_before() {
    let routes = default_routes(&[]);
    for (unit, selector, answer) in [
        (75, "nowhere", AdmissionError::Route),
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
