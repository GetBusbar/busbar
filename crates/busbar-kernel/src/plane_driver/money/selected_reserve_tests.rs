// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A BUDGET OF A UNIT IS HARD FOR SELECTED UNITS OF WORK (design d). Each test admits real
//! selected units through the plane money's own selected admission
//! ([`PlaneMoney::admit_existing_selected`]) over a real [`GovState`]: the request states its
//! estimate before its money is asked, the admission reserves it on the group's
//! `{ budget: N, of: widget_points, per: month }` (a made-up sum, on a plane name only these tests
//! use), each attempt resizes the unit's one hold to its own stated estimates, and the selected
//! terminal transfer hands the hold to the checkpoint entry that posts the unit's counts. The
//! window is read under the bucket's shard guard: the settled count of the sum and the live holds
//! on it.

use std::num::NonZeroU32;
use std::sync::{Arc, Barrier};

use busbar_contract::count::Count;
use busbar_contract::records::VirtualKey;
use busbar_contract::UnitKey;
use busbar_ports::codec::fallback_wire::EstimateValue;
use busbar_ports::plane::{PlaneIn, PlaneOut, TargetIn, UsageClass};
use busbar_ports::PortError;

use crate::config::groups::{GroupCfg, LimitCfg};
use crate::cost::CostBasis;
use crate::governance::unit_window::CellKey;
use crate::governance::units::{install_unit_sums, UnitSum};
use crate::governance::{budget_window, whole_count, GovState, LimitBlocked};
use crate::host_services::{
    InvocationContext, KernelServices, NativeInvocationAdmission, Nest, NestDone, NestRoute,
    ServingGeneration,
};
use crate::plane_driver::port_session::{Calls, Effects, RequestDeclaration, Task};
use crate::plane_driver::request_admission::{CommittingRequest, RequestAllocation, RequestRoutes};
use crate::plane_driver::usage::UnitEstimates;
use crate::plane_driver::{
    EndPost, FeeRefund, NativeAdmissionError, NativeAttemptError, NativeRequestMoney, PlaneMoney,
};

/// The plane instance: the sum's declaring plane and the seat's name, unique to these tests.
const INSTANCE: &str = "selreserveseat";
const SUM: &str = "widget_points";
/// 2023-11-14 22:13:20 UTC: mid-month.
const NOW: u64 = 1_700_000_000;

fn install_fixture() {
    install_unit_sums(vec![UnitSum {
        name: SUM.into(),
        plane: INSTANCE.into(),
        fallback: false,
        classes: vec!["widgets".into(), "gadgets".into()].into_boxed_slice(),
    }])
    .expect("the fixture sum installs");
}

fn n(count: u64) -> Count {
    whole_count(count)
}

/// The plane's declared classes: `widgets` is its attempt class, `gadgets` its session class.
fn declared() -> Vec<UsageClass> {
    ["widgets", "gadgets"]
        .into_iter()
        .map(|class| UsageClass {
            class: class.into(),
            unit: busbar_plugin_abi::plane::UNIT_COUNT,
            expected_units: None,
        })
        .collect()
}

/// The selected plane's declaration: attempt usage over `widgets`.
struct Widgets(Vec<UsageClass>, Vec<Box<str>>);

impl Calls for Widgets {
    type Session = ();
    fn usage_metadata(&self) -> (u64, Arc<[UsageClass]>, Arc<[Box<str>]>) {
        (
            busbar_ports::codec::fallback_wire::words::FB_ATTEMPT_USAGE,
            self.0.as_slice().into(),
            self.1.as_slice().into(),
        )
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

/// The unit's actual Task declaration, as the selected admission requires it.
fn declaration(context: &InvocationContext) -> RequestDeclaration {
    let calls = Widgets(declared(), vec!["widgets".into()]);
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

struct NoChildren;
impl NestRoute for NoChildren {
    fn nest(&self, _: InvocationContext, _: Nest, _: NestDone) {
        panic!("no child in these units");
    }
}

/// Captures the audit facts a selected activation requires.
struct Posted;
impl EndPost for Posted {
    fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
    fn checkpoint_facts(&self, _: UnitKey, out: &mut Vec<u8>) -> bool {
        out.push(1);
        true
    }
}

/// Group `g` with a hard monthly budget of `cap` of the sum, through the limit grammar.
fn budget(cap: u64) -> Arc<CostBasis> {
    budget_mode(cap, "cut")
}

fn budget_mode(cap: u64, mode: &str) -> Arc<CostBasis> {
    let suffix = if mode == "finish" {
        ", on_exhaustion: finish"
    } else {
        ""
    };
    let limit = format!("{{ budget: {cap}, of: {SUM}, per: month{suffix} }}");
    let groups = std::collections::BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            enabled: true,
            limits: vec![busbar_contract::yaml::from_str::<LimitCfg>(&limit).expect("parses")],
            ..Default::default()
        },
    )]);
    Arc::new(CostBasis::resolve_parts(None, 0, &groups))
}

struct Rig {
    gov: Arc<GovState>,
    money: Arc<PlaneMoney>,
    cost: Arc<CostBasis>,
    key: Arc<VirtualKey>,
}

async fn rig(id: &str, cap: u64) -> Rig {
    install_fixture();
    let gov = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .expect("gov"),
    );
    let money = Arc::new(PlaneMoney::new(Arc::clone(&gov), Arc::new(Posted)));
    Rig {
        gov,
        money,
        cost: budget(cap),
        key: Arc::new(VirtualKey {
            id: id.into(),
            enabled: true,
            group: Some("g".into()),
            ..Default::default()
        }),
    }
}

/// Unit `unit`'s live invocation, registered under the rig's key on the tests' plane.
fn context(rig: &Rig, unit: u64) -> (InvocationContext, NativeInvocationAdmission) {
    let core = Arc::new(KernelServices::new());
    let caller = busbar_contract::services::Caller::for_test(
        Arc::from(INSTANCE),
        busbar_contract::kinds::codes::KindCode::Plane,
    );
    let lease = core.admit_native_invocation(&caller).unwrap();
    assert!(core.units().pre_admitted_for(
        unit,
        &caller,
        crate::host_units::UnitRecord {
            principal: Some(Arc::clone(&rig.key)),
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

/// The unit's committing request, stating that it expects `expect` widgets.
fn committing(rig: &Rig, context: &InvocationContext, expect: u64) -> CommittingRequest {
    let routes = RequestRoutes::new(INSTANCE, None, None, None).unwrap();
    let mut receipt = RequestAllocation::new(context.clone(), Arc::clone(&rig.cost), NOW)
        .unwrap()
        .local(&routes)
        .unwrap();
    let classes: Arc<[UsageClass]> = declared().into();
    receipt.estimate(UnitEstimates::of(
        &classes,
        [("widgets", expect, 0u32)].into_iter(),
    ));
    receipt.begin().unwrap()
}

/// One selected unit's admission, stating `expect` widgets before its money is asked.
fn admit(
    rig: &Rig,
    context: &InvocationContext,
    expect: u64,
) -> Result<NativeRequestMoney, NativeAdmissionError> {
    rig.money.admit_existing_selected(
        committing(rig, context, expect),
        declaration(context),
        context.generation().routing_generation().unwrap(),
        NonZeroU32::new(2).unwrap(),
        FeeRefund::CallerStatus,
    )
}

/// The group's monthly window of the sum, read under its bucket's shard guard (the lock that
/// guards the settled count): (settled, reserved).
fn used(gov: &GovState) -> (Count, Count) {
    let bucket = crate::cost::group_bucket_id("g", "month", None);
    let cell = CellKey {
        bucket: Arc::from(bucket.as_str()),
        window: budget_window("month", NOW),
        unit: Arc::from(SUM),
    };
    let map = gov.budget.shard_at(gov.budget.shard_index(&bucket)).read();
    let settled = map
        .get(bucket.as_str())
        .filter(|held| held.window_start == cell.window)
        .map_or(Count::ZERO, |held| held.unit_total(SUM));
    let reserved = gov.unit_windows.reserved(&cell);
    drop(map);
    (settled, reserved)
}

/// An attempt's stated estimate of `widgets`.
fn attempt(value: EstimateValue) -> [(Box<str>, EstimateValue); 1] {
    [("widgets".into(), value)]
}

fn known(amount: u64) -> EstimateValue {
    EstimateValue::Known { amount, scale: 0 }
}

fn refused_on_the_sum(error: &NativeAdmissionError) -> bool {
    matches!(
        error,
        NativeAdmissionError::Blocked(blocked)
            if matches!(**blocked, LimitBlocked::Limit { metric: "budget", of: Some(SUM), .. })
    )
}

#[tokio::test]
async fn a_second_selected_unit_whose_estimate_does_not_fit_is_refused_before_its_upstream() {
    let rig = rig("sel-reserve-refused", 10).await;
    let (first, _first_lease) = context(&rig, 301);
    let admitted = admit(&rig, &first, 6).expect("the first estimate fits");
    assert_eq!(
        used(&rig.gov),
        (n(0), n(6)),
        "the first unit holds its estimate"
    );

    let (second, _second_lease) = context(&rig, 302);
    match admit(&rig, &second, 6) {
        Err(error) => assert!(
            refused_on_the_sum(&error),
            "refused as a dry budget of the sum: {error:?}"
        ),
        Ok(_) => panic!("6 held + 6 asked passes the cap of 10"),
    }
    // Refused before any of its work: no effect phase opened, no Open, nothing more held.
    assert!(!second.effects_allowed());
    assert_eq!(rig.money.open_units(), 1);
    assert_eq!(used(&rig.gov), (n(0), n(6)));
    drop(admitted);
}

#[tokio::test]
async fn each_attempt_resizes_the_selected_units_one_hold() {
    let rig = rig("sel-reserve-retry", 10).await;
    let (first, _first_lease) = context(&rig, 311);
    let admitted = admit(&rig, &first, 6).expect("the estimate fits");
    assert_eq!(used(&rig.gov), (n(0), n(6)));

    // Attempt 1 states 8: the one hold becomes 8, never 6 + 8.
    admitted.resize_for_attempt(&attempt(known(8))).unwrap();
    assert_eq!(used(&rig.gov), (n(0), n(8)));
    // Attempt 2 states 3: the hold shrinks to it.
    admitted.resize_for_attempt(&attempt(known(3))).unwrap();
    assert_eq!(used(&rig.gov), (n(0), n(3)));
    // An attempt stating 11 does not fit the cap: refused, the present hold stands.
    assert!(matches!(
        admitted.resize_for_attempt(&attempt(known(11))),
        Err(NativeAttemptError::Blocked)
    ));
    assert_eq!(used(&rig.gov), (n(0), n(3)));

    // A second unit fits next to the resized hold, and nothing more does.
    let (second, _second_lease) = context(&rig, 312);
    let _second = admit(&rig, &second, 7).expect("3 held + 7 fits the cap of 10");
    assert_eq!(used(&rig.gov), (n(0), n(10)));
    let (third, _third_lease) = context(&rig, 313);
    match admit(&rig, &third, 1) {
        Err(error) => assert!(refused_on_the_sum(&error), "{error:?}"),
        Ok(_) => panic!("the window is fully held"),
    }

    // An attempt that states its use unknown has no estimate: the unit holds nothing more and
    // its budget is settle-only.
    admitted
        .resize_for_attempt(&attempt(EstimateValue::Unknown))
        .unwrap();
    assert_eq!(used(&rig.gov), (n(0), n(7)));
}

#[tokio::test]
async fn refused_attempt_custody_preserves_the_original_hold() {
    let rig = rig("sel-reserve-custody", 10).await;
    let (first, _lease) = context(&rig, 315);
    let admitted = admit(&rig, &first, 6).unwrap();
    for estimate in [3, 8] {
        let result = admitted.stage_stale_attempt_for_test(&attempt(known(estimate)));
        assert!(matches!(result, Err(NativeAttemptError::Custody)));
        assert_eq!(used(&rig.gov), (n(0), n(6)));
    }
    let (second, _second_lease) = context(&rig, 316);
    let _second = admit(&rig, &second, 4).expect("the original four units of headroom remain");
}

#[tokio::test]
async fn a_pending_fee_keeps_the_selected_hold_until_the_counts_post() {
    let rig = rig("sel-reserve-pending", 10).await;
    let (first, _first_lease) = context(&rig, 321);
    let admitted = admit(&rig, &first, 6).expect("the estimate fits");
    let mut terminal = admitted.terminal_receipt().unwrap();
    let rollback = rig.money.admission_rollback(admitted.request()).unwrap();
    assert_eq!(used(&rig.gov), (n(0), n(6)));

    // The unit ends at startup: its terminal transfer is owned while its fee is still open, and
    // its Open (the fee's last participant) is removed after. The counts have not posted, so the
    // hold stays, now owned by the pending checkpoint entry.
    drop(rollback);
    assert_eq!(rig.money.open_units(), 0);
    assert_eq!(
        used(&rig.gov),
        (n(0), n(6)),
        "the hold outlives the fee's participants"
    );
    // A flush before the terminal reader took the result posts nothing: the hold stays.
    let _ = rig.gov.flush_unit_checkpoints().await;
    assert_eq!(used(&rig.gov), (n(0), n(6)));
    let snapshot = terminal.wait().await.unwrap();
    assert!(snapshot.ended);
    assert_eq!(used(&rig.gov), (n(0), n(6)), "resolved, not yet posted");

    // The flush that posts the unit's counts gives the hold back in the same step, once.
    let _ = rig.gov.flush_unit_checkpoints().await;
    assert_eq!(used(&rig.gov), (n(0), n(0)));
    assert_eq!(rig.gov.unit_windows.live_cells(), 0);
    let _ = rig.gov.flush_unit_checkpoints().await;
    assert_eq!(used(&rig.gov), (n(0), n(0)));
}

#[tokio::test]
async fn a_cancelled_selected_unit_gives_its_hold_back() {
    let rig = rig("sel-reserve-cancel", 10).await;
    let (first, _first_lease) = context(&rig, 331);
    let admitted = admit(&rig, &first, 6).expect("the estimate fits");
    let mut terminal = admitted.terminal_receipt().unwrap();
    let rollback = rig.money.admission_rollback(admitted.request()).unwrap();
    admitted
        .work_ended(crate::plane_driver::usage::Ending::Cancel {
            cause: busbar_contract::caps::ReasonCode::ClientGone,
            far_end_answered: false,
            streamed: false,
        })
        .unwrap();
    drop(rollback);
    let snapshot = terminal.wait().await.unwrap();
    assert!(matches!(&snapshot.partitions.as_ref().unwrap().disposition,
        crate::governance::unit_checkpoint::partitions::Disposition::Cancel { reason }
        if reason.as_str() == busbar_contract::caps::ReasonCode::ClientGone.as_str()));
    let _ = rig.gov.flush_unit_checkpoints().await;
    assert_eq!(
        used(&rig.gov),
        (n(0), n(0)),
        "the cancelled unit holds nothing"
    );
    assert_eq!(rig.gov.unit_windows.live_cells(), 0);

    // The whole cap is free again for the next unit.
    let (second, _second_lease) = context(&rig, 332);
    let _second = admit(&rig, &second, 10).expect("nothing is held any more");
    assert_eq!(used(&rig.gov), (n(0), n(10)));
}

#[tokio::test]
async fn racing_selected_admissions_never_hold_past_the_cap() {
    const RACERS: usize = 8;
    let rig = rig("sel-reserve-race", 10).await;
    let start = Barrier::new(RACERS);
    // Prepare before spawning: a fixture panic cannot strand a worker at the start barrier.
    let inputs: Vec<_> = (0..RACERS)
        .map(|at| {
            let (context, lease) = context(&rig, 341 + at as u64);
            let request = committing(&rig, &context, 3);
            let declared = declaration(&context);
            (context, lease, request, declared)
        })
        .collect();
    std::thread::scope(|scope| {
        let workers: Vec<_> = inputs
            .into_iter()
            .map(|(context, lease, request, declared)| {
                let (rig, start) = (&rig, &start);
                scope.spawn(move || {
                    start.wait();
                    let outcome = rig.money.admit_existing_selected(
                        request,
                        declared,
                        context.generation().routing_generation().unwrap(),
                        NonZeroU32::new(2).unwrap(),
                        FeeRefund::CallerStatus,
                    );
                    (outcome, context, lease)
                })
            })
            .collect();
        // Retain every result and invocation while inspecting the reservation window. No worker
        // waits for an assertion to succeed, so an admission failure cannot deadlock unwind.
        let results: Vec<_> = workers.into_iter().map(|worker| worker.join()).collect();
        let results: Vec<_> = results.into_iter().map(Result::unwrap).collect();
        let admitted = results
            .iter()
            .filter(|(result, _, _)| result.is_ok())
            .count();
        for (result, _, _) in &results {
            if let Err(error) = result {
                assert!(refused_on_the_sum(error), "{error:?}");
            }
        }
        assert_eq!(admitted, 3);
        assert_eq!(used(&rig.gov), (n(0), n(9)));
    });
}

#[tokio::test]
async fn selected_unit_budget_cuts_live_work_but_allows_an_admitted_request_to_finish() {
    use crate::plane_driver::cancel::Checkpoint;
    use crate::plane_driver::usage::SessionUsage;
    use busbar_plugin_abi::plane::{UsageRec, SRC_REPORTED};
    let rig = rig("sel-session-cut", 10).await;
    let (context, _lease) = context(&rig, 391);
    let descriptor = declaration(&context);
    let selected = rig
        .money
        .admit_existing_selected(
            committing(&rig, &context, 6),
            descriptor.clone(),
            context.generation().routing_generation().unwrap(),
            NonZeroU32::new(2).unwrap(),
            FeeRefund::CallerStatus,
        )
        .unwrap();
    let mut usage = SessionUsage::declaring(&["gadgets"]);
    usage
        .answer(
            "gadgets",
            UsageRec {
                amount: 11,
                scale: 0,
                source: SRC_REPORTED,
            },
        )
        .unwrap();
    selected.observe_session(&descriptor, &usage).unwrap();
    assert_eq!(selected.checkpoint().unwrap(), Checkpoint::Continue);
    rig.money
        .shard(selected.request().unit())
        .get_mut(&selected.request().unit())
        .unwrap()
        .session = true;
    assert_eq!(selected.checkpoint().unwrap(), Checkpoint::Cut);
}

#[tokio::test]
async fn selected_finish_unit_budget_records_overshoot_without_cutting() {
    use crate::plane_driver::cancel::Checkpoint;
    use crate::plane_driver::usage::SessionUsage;
    use busbar_plugin_abi::plane::{UsageRec, SRC_REPORTED};
    let mut rig = rig("sel-session-finish", 10).await;
    rig.cost = budget_mode(10, "finish");
    let (context, _lease) = context(&rig, 392);
    let descriptor = declaration(&context);
    let selected = rig
        .money
        .admit_existing_selected(
            committing(&rig, &context, 6),
            descriptor.clone(),
            context.generation().routing_generation().unwrap(),
            NonZeroU32::new(2).unwrap(),
            FeeRefund::CallerStatus,
        )
        .unwrap();
    rig.money
        .shard(selected.request().unit())
        .get_mut(&selected.request().unit())
        .unwrap()
        .session = true;
    let mut usage = SessionUsage::declaring(&["gadgets"]);
    usage
        .answer(
            "gadgets",
            UsageRec {
                amount: 11,
                scale: 0,
                source: SRC_REPORTED,
            },
        )
        .unwrap();
    selected.observe_session(&descriptor, &usage).unwrap();
    assert_eq!(selected.checkpoint().unwrap(), Checkpoint::Continue);
    let all = rig.money.shard(selected.request().unit());
    let overshoot = &all.get(&selected.request().unit()).unwrap().unit_overshoot;
    assert_eq!(overshoot.len(), 1);
    assert_eq!((overshoot[0].1, overshoot[0].2), (SUM, n(1)));
}

#[tokio::test]
async fn selected_priced_session_checks_the_exact_hard_and_finish_boundaries() {
    use crate::plane_driver::cancel::Checkpoint;
    use crate::plane_driver::usage::SessionUsage;
    use busbar_kernel_ledger::cost::UnitRate;
    use busbar_plugin_abi::plane::{UsageRec, SRC_REPORTED};
    for (at, finish) in [(393, false), (394, true)] {
        let mut rig = rig("sel-priced-boundary", 10).await;
        let limit = if finish {
            "{ budget: 1, per: month, on_exhaustion: finish }"
        } else {
            "{ budget: 1, per: month }"
        };
        let groups = std::collections::BTreeMap::from([(
            "g".to_string(),
            GroupCfg {
                enabled: true,
                limits: vec![busbar_contract::yaml::from_str::<LimitCfg>(limit).unwrap()],
                ..Default::default()
            },
        )]);
        let rates = std::collections::BTreeMap::from([(
            crate::plane_driver::port::PortSeat::instance_lane(INSTANCE).to_string(),
            crate::config::RateEntryCfg {
                units: std::collections::BTreeMap::from([(
                    "gadgets".into(),
                    UnitRate::from_whole_micros(10_000).unwrap(),
                )]),
            },
        )]);
        rig.cost = Arc::new(CostBasis::resolve_parts(Some(&rates), 0, &groups));
        let (context, _lease) = context(&rig, at);
        let descriptor = declaration(&context);
        let selected = rig
            .money
            .admit_existing_selected(
                committing(&rig, &context, 0),
                descriptor.clone(),
                context.generation().routing_generation().unwrap(),
                NonZeroU32::new(2).unwrap(),
                FeeRefund::CallerStatus,
            )
            .unwrap();
        rig.money
            .shard(selected.request().unit())
            .get_mut(&selected.request().unit())
            .unwrap()
            .session = true;
        for amount in 0..=2 {
            let mut usage = SessionUsage::declaring(&["gadgets"]);
            usage
                .answer(
                    "gadgets",
                    UsageRec {
                        amount,
                        scale: 0,
                        source: SRC_REPORTED,
                    },
                )
                .unwrap();
            selected.observe_session(&descriptor, &usage).unwrap();
            assert_eq!(
                selected.checkpoint().unwrap(),
                if finish || amount == 0 {
                    Checkpoint::Continue
                } else {
                    Checkpoint::Cut
                },
                "finish={finish}, gadgets={amount}: one gadget costs exactly the one-cent cap"
            );
            let all = rig.money.shard(selected.request().unit());
            let overshoot = &all.get(&selected.request().unit()).unwrap().overshoot;
            if finish && amount >= 1 {
                assert_eq!(
                    overshoot.as_ref().map(|(_, over)| *over),
                    Some((amount - 1) * 10_000)
                );
            } else {
                assert!(overshoot.is_none());
            }
        }
    }
}

/// A SELECTED SESSION IS NEVER SERVED UNPRICED. The plane declares `gadgets` as a session class;
/// session usage is filed on the session origin's lane, and the request's present rate card cannot
/// price `gadgets` there. The group has no money limit, so no checkpoint would ever ask for a price:
/// the admission itself refuses the unit with its named code, before any hold or checkpoint. With
/// no rate card at all (billing off, as for an ordinary unit) the same unit is admitted.
#[tokio::test]
async fn a_selected_session_that_cannot_be_priced_is_refused_at_admission() {
    use busbar_kernel_ledger::cost::UnitRate;
    let mut rig = rig("sel-session-unpriced", 10).await;
    let groups = std::collections::BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            enabled: true,
            limits: vec![busbar_contract::yaml::from_str::<LimitCfg>(&format!(
                "{{ budget: 10, of: {SUM}, per: month }}"
            ))
            .unwrap()],
            ..Default::default()
        },
    )]);
    let rates = std::collections::BTreeMap::from([(
        crate::plane_driver::port::PortSeat::instance_lane(INSTANCE).to_string(),
        crate::config::RateEntryCfg {
            units: std::collections::BTreeMap::from([(
                "gadgets".into(),
                UnitRate::from_whole_micros(10_000).unwrap(),
            )]),
        },
    )]);
    rig.cost = Arc::new(CostBasis::resolve_parts(Some(&rates), 0, &groups));
    let (refused_unit, _refused_lease) = context(&rig, 395);
    let refused = admit(&rig, &refused_unit, 3).err();
    assert!(
        matches!(refused, Some(NativeAdmissionError::SelectedSessionUnpriced)),
        "{refused:?}"
    );
    let key = UnitKey::new(refused_unit.unit());
    assert!(
        rig.money.shard(key).get(&key).is_none(),
        "no unit is opened"
    );
    assert_eq!(used(&rig.gov), (n(0), n(0)), "no estimate is held");

    rig.cost = budget(10);
    let (context, _lease) = context(&rig, 396);
    assert!(admit(&rig, &context, 3).is_ok(), "billing off admits it");
}
