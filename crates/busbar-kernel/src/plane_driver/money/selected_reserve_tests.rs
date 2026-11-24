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
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use busbar_contract::count::Count;
use busbar_contract::records::VirtualKey;
use busbar_contract::UnitKey;
use busbar_plugin_abi::fallback_usage::EstimateValue;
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
            busbar_plugin_abi::plane::FB_ATTEMPT_USAGE,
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
    let limit = format!("{{ budget: {cap}, of: {SUM}, per: month }}");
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
        NativeAdmissionError::Blocked(LimitBlocked::Limit {
            metric: "budget",
            of: Some(SUM),
            ..
        })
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
        Err(NativeAttemptError::Blocked(_))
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
    terminal.wait().await.unwrap();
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
    let admitted = AtomicUsize::new(0);
    let refused = AtomicUsize::new(0);
    let start = Barrier::new(RACERS);
    let done = Barrier::new(RACERS + 1);
    let release = Barrier::new(RACERS + 1);
    std::thread::scope(|scope| {
        for at in 0..RACERS {
            let (rig, admitted, refused) = (&rig, &admitted, &refused);
            let (start, done, release) = (&start, &done, &release);
            scope.spawn(move || {
                let (context, _lease) = context(rig, 341 + at as u64);
                let request = committing(rig, &context, 3);
                let declared = declaration(&context);
                start.wait();
                let outcome = rig.money.admit_existing_selected(
                    request,
                    declared,
                    context.generation().routing_generation().unwrap(),
                    NonZeroU32::new(2).unwrap(),
                    FeeRefund::CallerStatus,
                );
                match &outcome {
                    Ok(_) => {
                        admitted.fetch_add(1, Ordering::SeqCst);
                    }
                    Err(error) => {
                        assert!(refused_on_the_sum(error), "{error:?}");
                        refused.fetch_add(1, Ordering::SeqCst);
                    }
                }
                // Every admitted unit stays live until the window is read.
                done.wait();
                release.wait();
                drop(outcome);
            });
        }
        done.wait();
        // 3 + 3 + 3 fits the cap of 10; a fourth 3 never does, however the admissions race.
        assert_eq!(admitted.load(Ordering::SeqCst), 3);
        assert_eq!(refused.load(Ordering::SeqCst), RACERS - 3);
        assert_eq!(used(&rig.gov), (n(0), n(9)));
        release.wait();
    });
}
