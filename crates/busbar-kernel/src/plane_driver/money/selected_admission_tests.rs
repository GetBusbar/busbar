// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::config::groups::GroupCfg;
use crate::plane_driver::money::{EndPost, FeeRefund, PlaneMoney, UsageView};
use crate::plane_driver::port_session::{Calls, Effects, RequestDeclaration, Task};
use busbar_ports::plane::{PlaneIn, PlaneOut, TargetIn, UsageClass};
use busbar_ports::PortError;
use std::num::NonZeroU32;

struct Declared(Vec<UsageClass>, Vec<Box<str>>, u64);
impl Declared {
    fn new() -> Self {
        Self(
            vec![
                UsageClass {
                    class: "tokens.custom".into(),
                    unit: busbar_plugin_abi::plane::UNIT_COUNT,
                    expected_units: None,
                },
                UsageClass {
                    class: "calls.custom".into(),
                    unit: busbar_plugin_abi::plane::UNIT_COUNT,
                    expected_units: None,
                },
            ],
            vec!["tokens.custom".into()],
            busbar_ports::codec::fallback_wire::words::FB_ATTEMPT_USAGE,
        )
    }
}
impl Calls for Declared {
    type Session = ();
    fn usage_metadata(&self) -> (u64, Arc<[UsageClass]>, Arc<[Box<str>]>) {
        (self.2, self.0.as_slice().into(), self.1.as_slice().into())
    }
    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Ok(())
    }
    fn piece(
        &self,
        _: &mut (),
        _: u32,
        _: u32,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        unreachable!()
    }
    fn rewrite(
        &self,
        _: &mut (),
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        unreachable!()
    }
    fn end(&self, _: (), _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Ok(())
    }
    fn probe(&self, _: &TargetIn<'_>, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        unreachable!()
    }
    fn render(
        &self,
        _: &PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        unreachable!()
    }
    fn upstream(
        &self,
        _: &mut (),
        _: &TargetIn<'_>,
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        unreachable!()
    }
}
struct RootEffects(InvocationContext);
impl Effects for RootEffects {
    fn invocation(&self) -> Option<&InvocationContext> {
        Some(&self.0)
    }
    fn emit(&self, _: u64, _: &[u8]) {
        panic!("initial declaration must not emit")
    }
}
fn declaration(context: &InvocationContext) -> RequestDeclaration {
    declaration_with(context, Declared::new())
}
fn declaration_with(context: &InvocationContext, calls: Declared) -> RequestDeclaration {
    let effects = RootEffects(context.clone());
    let input = PlaneIn {
        route: 1,
        flags: 0,
        auth: 0,
        method: "POST",
        path: "/",
        query: "",
        headers: &[],
        identity: &[],
        request_id: context.unit(),
        carrier: 0,
        work: "",
        ticket_record: &[],
    };
    let (task, _) = Task::begin(&calls, &input, &[], &effects).unwrap();
    task.request_declaration().unwrap()
}
struct CapturedPost(bool);
impl EndPost for CapturedPost {
    fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
    fn checkpoint_facts(&self, _: UnitKey, out: &mut Vec<u8>) -> bool {
        if self.0 {
            out.push(1);
        }
        self.0
    }
}
async fn selected_fixture(
    unit: u64,
    audit: bool,
) -> (
    Arc<PlaneMoney>,
    Arc<GovState>,
    InvocationContext,
    NativeInvocationAdmission,
    CommittingRequest,
) {
    selected_fixture_with_post(unit, Arc::new(CapturedPost(audit))).await
}

async fn selected_fixture_with_post(
    unit: u64,
    post: Arc<dyn EndPost>,
) -> (
    Arc<PlaneMoney>,
    Arc<GovState>,
    InvocationContext,
    NativeInvocationAdmission,
    CommittingRequest,
) {
    selected_fixture_options(unit, post, false, false).await
}

async fn selected_fixture_options(
    unit: u64,
    post: Arc<dyn EndPost>,
    counted: bool,
    exhausted: bool,
) -> (
    Arc<PlaneMoney>,
    Arc<GovState>,
    InvocationContext,
    NativeInvocationAdmission,
    CommittingRequest,
) {
    let key = Arc::new(VirtualKey {
        id: "selected-payer".into(),
        enabled: true,
        group: Some("g".into()),
        ..Default::default()
    });
    let (context, lease) = context_with_key(unit, key);
    let groups = BTreeMap::from([(
        "g".into(),
        GroupCfg {
            enabled: true,
            limits: if exhausted {
                vec![busbar_contract::yaml::from_str("{ budget: 0, per: month }").unwrap()]
            } else {
                vec![]
            },
            ..Default::default()
        },
    )]);
    let cost = Arc::new(CostBasis::resolve_parts(None, 5, &groups));
    let routes = RequestRoutes::new("seat", None, None, None).unwrap();
    let allocation = RequestAllocation::new(context.clone(), cost, 100).unwrap();
    let allocation = if counted {
        allocation.counted()
    } else {
        allocation
    };
    let request = allocation.local(&routes).unwrap().begin().unwrap();
    let gov = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let money = Arc::new(PlaneMoney::new(gov.clone(), post));
    (money, gov, context, lease, request)
}

#[tokio::test]
async fn selected_startup_terminal_captures_latest_original_audit_facts() {
    use std::sync::atomic::{AtomicU8, Ordering};
    struct UpdatedPost(Arc<AtomicU8>);
    impl EndPost for UpdatedPost {
        fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
        fn checkpoint_facts(&self, _: UnitKey, out: &mut Vec<u8>) -> bool {
            out.push(self.0.load(Ordering::Acquire));
            true
        }
    }
    let facts = Arc::new(AtomicU8::new(1));
    let (money, _, context, _lease, request) =
        selected_fixture_with_post(103, Arc::new(UpdatedPost(facts.clone()))).await;
    let selected = money
        .admit_existing_selected(
            request,
            declaration(&context),
            context.generation().routing_generation().unwrap(),
            NonZeroU32::new(1).unwrap(),
            FeeRefund::CallerStatus,
        )
        .unwrap();
    let rollback = money.admission_rollback(selected.request()).unwrap();
    let mut terminal = selected.terminal_receipt().unwrap();
    facts.store(2, Ordering::Release);
    drop(rollback);
    let snapshot = terminal.wait().await.unwrap();
    assert_eq!(snapshot.audit.as_deref(), Some(&[2][..]));
    assert!(snapshot.ended);
    assert_eq!(money.open_units(), 0);
}

#[tokio::test]
async fn same_task_declaration_is_installed_before_effects_open() {
    let (money, _, context, _lease, request) = selected_fixture(71, true).await;
    let descriptor = declaration(&context);
    assert!(!context.effects_allowed());
    let selected = money
        .admit_existing_selected(
            request,
            descriptor,
            context.generation().routing_generation().unwrap(),
            NonZeroU32::new(1).unwrap(),
            FeeRefund::CallerStatus,
        )
        .unwrap();
    assert!(context.effects_allowed());
    assert_eq!(selected.request().unit(), UnitKey::new(71));
    let view = money.usage_view(selected.request().unit()).unwrap();
    let UsageView::Partitioned(snapshot) = view.as_ref() else {
        panic!("selected admission must expose its accepted partition")
    };
    let parts = snapshot.partitions.as_ref().unwrap();
    assert_eq!(
        parts.attempt_classes,
        std::collections::BTreeSet::from(["tokens.custom".into()])
    );
    assert_eq!(parts.physical_classes, parts.attempt_classes);
    assert!(parts.attempts.is_empty());
    assert_eq!(parts.session_origin.lane, "seat\u{1f}");
    assert_eq!(money.open_units(), 1);
}

#[tokio::test]
async fn another_tasks_context_cannot_open_selected_money() {
    let (money, _, context, _lease, request) = selected_fixture(72, true).await;
    let (other, _other_lease) = context_with_key(73, context.principal().unwrap().clone());
    assert!(money
        .admit_existing_selected(
            request,
            declaration(&other),
            context.generation().routing_generation().unwrap(),
            NonZeroU32::new(1).unwrap(),
            FeeRefund::CallerStatus,
        )
        .is_err());
    assert!(!context.effects_allowed());
    assert_eq!(money.open_units(), 0);
}

#[tokio::test]
async fn missing_initial_audit_custody_refunds_admission_before_return() {
    let (money, gov, context, _lease, request) = selected_fixture(74, false).await;
    let cost = request.cost().clone();
    let key = request.key().clone();
    assert!(money
        .admit_existing_selected(
            request,
            declaration(&context),
            context.generation().routing_generation().unwrap(),
            NonZeroU32::new(1).unwrap(),
            FeeRefund::CallerStatus,
        )
        .is_err());
    assert!(!context.effects_allowed());
    assert_eq!(money.open_units(), 0);
    let usage = gov
        .derived_bucket_usage_async(&cost, &key.id, crate::governance::WINDOW_TOTAL, true, 100)
        .await
        .unwrap();
    assert_eq!(usage.requests, 0);
    assert_eq!(usage.spend_cents, 0);
}

#[tokio::test]
async fn another_snapshots_generation_cannot_label_selected_custody() {
    let (money, _, context, _lease, request) = selected_fixture(75, true).await;
    let (other, _other_lease) = context_with_key(76, context.principal().unwrap().clone());
    assert!(money
        .admit_existing_selected(
            request,
            declaration(&context),
            other.generation().routing_generation().unwrap(),
            NonZeroU32::new(1).unwrap(),
            FeeRefund::CallerStatus,
        )
        .is_err());
    assert!(!context.effects_allowed());
    assert_eq!(money.open_units(), 0);
}

#[tokio::test]
async fn retired_receipt_settles_only_its_original_money_open_once() {
    let (money, gov, context, _lease, request) = selected_fixture(77, true).await;
    let cost = request.cost().clone();
    let key = request.key().clone();
    let admitted = money
        .admit_existing(request, Arc::from([]), FeeRefund::CallerStatus)
        .unwrap();
    let (other, _, _, _other_lease, other_request) = selected_fixture(77, true).await;
    let _other_admitted = other
        .admit_existing(other_request, Arc::from([]), FeeRefund::CallerStatus)
        .unwrap();
    let end = crate::plane_driver::UnitEnd {
        caller_status: 500,
        cut: false,
        refused_unspent: true,
    };
    context.retire();
    assert!(other.settle_admitted(&admitted, end).is_err());
    assert_eq!(other.open_units(), 1);
    assert!(money.settle_admitted(&admitted, end).unwrap());
    assert!(!money.settle_admitted(&admitted, end).unwrap());
    let usage = gov
        .derived_bucket_usage_async(&cost, &key.id, crate::governance::WINDOW_TOTAL, true, 100)
        .await
        .unwrap();
    assert_eq!((usage.requests, usage.spend_cents), (0, 0));
}

#[tokio::test]
async fn callback_rollback_owns_only_original_admission_until_handoff_commits() {
    let (money, gov, context, _lease, request) = selected_fixture(78, true).await;
    let cost = request.cost().clone();
    let key = request.key().clone();
    let admitted = money
        .admit_existing(request, Arc::from([]), FeeRefund::CallerStatus)
        .unwrap();
    let (foreign, _, _, _foreign_lease, foreign_request) = selected_fixture(79, true).await;
    let other = foreign
        .admit_existing(foreign_request, Arc::from([]), FeeRefund::CallerStatus)
        .unwrap();
    assert!(foreign.admission_rollback(&admitted).is_err());
    let guard = money.admission_rollback(&admitted).unwrap();
    assert!(guard.accepts(&admitted));
    assert!(!guard.accepts(&other));
    assert_eq!(money.open_units(), 1);
    drop(guard);
    assert_eq!(money.open_units(), 0);
    assert!(!context.is_live());
    let usage = gov
        .derived_bucket_usage_async(&cost, &key.id, crate::governance::WINDOW_TOTAL, true, 100)
        .await
        .unwrap();
    assert_eq!((usage.requests, usage.spend_cents), (0, 0));

    let (money, _, context, _lease, request) = selected_fixture(80, true).await;
    let admitted = money
        .admit_existing(request, Arc::from([]), FeeRefund::CallerStatus)
        .unwrap();
    money.admission_rollback(&admitted).unwrap().commit();
    assert_eq!(money.open_units(), 1);
    assert!(context.is_live());
}

#[tokio::test]
async fn selected_session_reports_keep_source_precedence_and_reject_attempt_classes_atomically() {
    use crate::plane_driver::usage::SessionUsage;
    use busbar_plugin_abi::plane::{UsageRec, SRC_REPORTED};
    let (money, _, context, _lease, request) = selected_fixture(98, true).await;
    let descriptor = declaration(&context);
    let selected = money
        .admit_existing_selected(
            request,
            descriptor.clone(),
            context.generation().routing_generation().unwrap(),
            NonZeroU32::new(1).unwrap(),
            FeeRefund::CallerStatus,
        )
        .unwrap();
    // The plane described both; the request declaration refuses `tokens.custom` (an attempt class).
    let mut usage = SessionUsage::declaring(&["calls.custom", "tokens.custom"]);
    // INTERFACE-MOVE row 20 (doctor-authorised): reported is the one source a session keeps.
    for (amount, source) in [(8, SRC_REPORTED)] {
        usage
            .answer(
                "calls.custom",
                UsageRec {
                    amount,
                    scale: 0,
                    source,
                },
            )
            .unwrap();
    }
    assert!(!selected.observe_session(&descriptor, &usage).unwrap());
    assert_eq!(
        selected.checkpoint().unwrap(),
        crate::plane_driver::cancel::Checkpoint::Continue
    );
    let before = money.usage_view(selected.request().unit()).unwrap();
    let UsageView::Partitioned(before) = before.as_ref() else {
        panic!("selected view")
    };
    let projected =
        crate::governance::unit_checkpoint::partitions::ValidatedSelectedCheckpoint::try_from(
            before.as_ref(),
        )
        .unwrap()
        .project()
        .unwrap();
    let class = &projected.partitions[0].classes["calls.custom"];
    assert_eq!(
        class.billed.unwrap().count,
        busbar_contract::Count::from_micros(8_000_000)
    );
    usage
        .answer(
            "calls.custom",
            UsageRec {
                amount: 12,
                scale: 0,
                source: SRC_REPORTED,
            },
        )
        .unwrap();
    usage
        .answer(
            "tokens.custom",
            UsageRec {
                amount: 100,
                scale: 0,
                source: SRC_REPORTED,
            },
        )
        .unwrap();
    assert!(selected.observe_session(&descriptor, &usage).is_err());
    let after = money.usage_view(selected.request().unit()).unwrap();
    let UsageView::Partitioned(after) = after.as_ref() else {
        panic!("selected view")
    };
    assert_eq!(
        before, after,
        "malformed session answer must publish nothing"
    );
}

#[tokio::test]
async fn selected_callback_rollback_transfers_fee_finality_before_releasing_open() {
    use crate::governance::unit_checkpoint::partitions::{CapturedFee, Disposition, FeeResult};
    let (money, gov, context, _lease, request) = selected_fixture(99, true).await;
    let selected = money
        .admit_existing_selected(
            request,
            declaration(&context),
            context.generation().routing_generation().unwrap(),
            NonZeroU32::new(1).unwrap(),
            FeeRefund::CallerStatus,
        )
        .unwrap();
    let mut terminal = selected.terminal_receipt().unwrap();
    assert!(
        selected.terminal_receipt().is_err(),
        "one actual terminal reader"
    );
    let guard = money.admission_rollback(selected.request()).unwrap();
    assert!(guard.accepts(selected.request()));
    drop(guard);
    assert_eq!(money.open_units(), 0);
    assert!(!context.is_live());
    let final_snapshot = terminal.wait().await.unwrap();
    let parts = final_snapshot.partitions.as_ref().unwrap();
    assert_eq!(parts.disposition, Disposition::Failed);
    assert!(parts.attempts.is_empty());
    assert!(matches!(
        parts.fee,
        CapturedFee::ResolvedOwner {
            result: FeeResult::Refunded,
            ..
        }
    ));
    assert!(!final_snapshot.metered);
    assert!(final_snapshot.ended);
    let usage = gov
        .derived_bucket_usage_async(
            selected.request().cost(),
            &selected.request().key().id,
            crate::governance::WINDOW_TOTAL,
            true,
            100,
        )
        .await
        .unwrap();
    assert_eq!(usage.requests, 0);
    assert_eq!(usage.spend_cents, 0);
    drop(terminal);
    let mut retry = selected.terminal_receipt().unwrap();
    assert!(
        Arc::ptr_eq(&final_snapshot, &retry.wait().await.unwrap()),
        "retry retains final Arc"
    );
}

#[tokio::test]
async fn selected_work_end_survives_late_cancel_and_legacy_settlement_cannot_remove_it() {
    use crate::plane_driver::usage::Ending;
    let (money, _, context, _lease, request) = selected_fixture(100, true).await;
    let selected = money
        .admit_existing_selected(
            request,
            declaration(&context),
            context.generation().routing_generation().unwrap(),
            NonZeroU32::new(1).unwrap(),
            FeeRefund::CallerStatus,
        )
        .unwrap();
    selected.work_ended(Ending::End).unwrap();
    selected
        .work_ended(Ending::Cancel {
            cause: busbar_contract::caps::ReasonCode::ClientGone,
            far_end_answered: false,
            streamed: true,
        })
        .unwrap();
    money.settle_end_as(
        selected.request().unit(),
        crate::plane_driver::UnitEnd {
            caller_status: 500,
            cut: true,
            refused_unspent: false,
        },
    );
    assert_eq!(
        money.open_units(),
        1,
        "selected finality requires its actual delivery join"
    );
    assert_eq!(selected.work_ending().unwrap(), Some(Ending::End));
}

#[tokio::test]
async fn terminal_admission_equality_retains_exact_owner_after_retirement() {
    let (money, _, context, _lease, request) = selected_fixture(101, true).await;
    let selected = money
        .admit_existing_selected(
            request,
            declaration(&context),
            context.generation().routing_generation().unwrap(),
            NonZeroU32::new(1).unwrap(),
            FeeRefund::CallerStatus,
        )
        .unwrap();
    let clone = selected.request().clone();
    let (other_money, _, other_context, _other_lease, other_request) =
        selected_fixture(101, true).await;
    let other = other_money
        .admit_existing_selected(
            other_request,
            declaration(&other_context),
            other_context.generation().routing_generation().unwrap(),
            NonZeroU32::new(1).unwrap(),
            FeeRefund::CallerStatus,
        )
        .unwrap();
    context.retire();
    assert!(selected.request().same_admission(&clone));
    assert!(!selected.request().same_admission(other.request()));
}

#[tokio::test]
async fn selected_startup_rollback_preserves_original_fee_marker_after_initial_answer() {
    use crate::governance::unit_checkpoint::partitions::{CapturedFee, Disposition, FeeResult};
    use crate::plane_driver::usage::SessionUsage;
    let (money, _, context, _lease, request) = selected_fixture(102, true).await;
    let descriptor = declaration(&context);
    let selected = money
        .admit_existing_selected(
            request,
            descriptor.clone(),
            context.generation().routing_generation().unwrap(),
            NonZeroU32::new(1).unwrap(),
            FeeRefund::PlaneFeeUnits(Arc::from([1])),
        )
        .unwrap();
    let guard = money.admission_rollback(selected.request()).unwrap();
    let mut terminal = selected.terminal_receipt().unwrap();
    let mut usage = SessionUsage::declaring(&["calls.custom"]);
    usage
        .answer(
            "calls.custom",
            busbar_plugin_abi::plane::UsageRec {
                amount: 1,
                scale: 0,
                source: busbar_plugin_abi::plane::SRC_REPORTED,
            },
        )
        .unwrap();
    selected.observe_session(&descriptor, &usage).unwrap();
    selected
        .work_ended(crate::plane_driver::usage::Ending::Failed)
        .unwrap();
    drop(guard);
    assert_eq!(money.open_units(), 0);
    let snapshot = terminal.wait().await.unwrap();
    let parts = snapshot.partitions.as_ref().unwrap();
    assert_eq!(parts.disposition, Disposition::Failed);
    assert!(
        parts.session.is_none(),
        "fee marker never becomes quantity usage"
    );
    assert!(matches!(parts.fee, CapturedFee::ResolvedOwner { result: FeeResult::Charged, .. }),
        "the original fee-unit policy decides its original fee, independently of quantity disposition");
}

#[tokio::test]
async fn prepared_estimates_only_keeps_legacy_tokens_out_of_attempt_partitions() {
    let (money, _, context, _lease, request) = selected_fixture(104, true).await;
    let mut calls = Declared::new();
    calls.1.clear();
    calls.2 = busbar_ports::codec::fallback_wire::words::FB_PREPARED_ESTIMATES;
    let selected = money
        .admit_existing_selected(
            request,
            declaration_with(&context, calls),
            context.generation().routing_generation().unwrap(),
            NonZeroU32::new(1).unwrap(),
            FeeRefund::CallerStatus,
        )
        .unwrap();
    let view = money.usage_view(selected.request().unit()).unwrap();
    let UsageView::Partitioned(snapshot) = view.as_ref() else {
        panic!("selected view")
    };
    let parts = snapshot.partitions.as_ref().unwrap();
    assert!(parts.attempt_classes.is_empty());
    assert!(parts.physical_classes.is_empty());
    assert!(parts.declared_classes.contains("tokens.custom"));
}

#[tokio::test]
async fn counted_selected_admission_bypasses_exhausted_money_budget() {
    let (money, _, context, _lease, request) =
        selected_fixture_options(105, Arc::new(CapturedPost(true)), true, true).await;
    assert!(!request.charges_money());
    let selected = money
        .admit_existing_selected(
            request,
            declaration(&context),
            context.generation().routing_generation().unwrap(),
            NonZeroU32::new(1).unwrap(),
            FeeRefund::CallerStatus,
        )
        .expect("a counted route is admitted despite an exhausted money budget");
    assert!(!selected.request().charges_money());
}

#[tokio::test]
async fn selected_session_refuses_observation_owned_and_out_of_range_facts() {
    use crate::plane_driver::usage::SessionUsage;
    use crate::plane_driver::NativeAttemptError;
    use busbar_plugin_abi::plane::{UsageRec, SRC_REPORTED};
    let (money, _, context, _lease, request) = selected_fixture(198, true).await;
    let descriptor = declaration(&context);
    let selected = money
        .admit_existing_selected(
            request,
            descriptor.clone(),
            context.generation().routing_generation().unwrap(),
            NonZeroU32::new(1).unwrap(),
            FeeRefund::CallerStatus,
        )
        .unwrap();
    let key = selected.request().unit();
    {
        let mut all = money.shard(key);
        let open = all.get_mut(&key).unwrap();
        let index = open
            .money
            .classes
            .iter()
            .position(|c| c == "calls.custom")
            .unwrap() as u32;
        open.observation_classes.insert(index);
    }
    let mut usage = SessionUsage::declaring(&["calls.custom"]);
    usage
        .answer(
            "calls.custom",
            UsageRec {
                amount: 1,
                scale: 0,
                source: SRC_REPORTED,
            },
        )
        .unwrap();
    assert!(matches!(
        selected.observe_session(&descriptor, &usage),
        Err(NativeAttemptError::Usage)
    ));
    money
        .shard(key)
        .get_mut(&key)
        .unwrap()
        .observation_classes
        .clear();
    let mut usage = SessionUsage::declaring(&["calls.custom"]);
    usage
        .answer(
            "calls.custom",
            UsageRec {
                amount: i64::MAX as u64 + 1,
                scale: 6,
                source: SRC_REPORTED,
            },
        )
        .unwrap();
    assert!(matches!(
        selected.observe_session(&descriptor, &usage),
        Err(NativeAttemptError::Usage)
    ));
}
