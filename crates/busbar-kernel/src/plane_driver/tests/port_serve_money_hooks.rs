// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Hooks on the native request path (gap G7 of the inbound admission design, v1.5.5 row E24).
//! A native request is a pending admission: its walk is resolved, then its money is asked. The
//! route's hooks are heard between the two, so a hook that refuses has spoken before any unit
//! is opened and before anything is charged; a hook that allows lets the money be asked once.
//!
//! Each test drives one whole session (`port_serve::run_session`) over a real pending
//! admission whose monetary callback writes "money" into the test's order and then refuses
//! (402): "the money was asked", and when, is what the order shows. The plane is scripted.

use super::*;
use crate::config::{PolicyOnError, PromptAccess, UserAccess};
use crate::host_services::{
    InvocationContext, KernelServices, NativeInvocationAdmission, Nest, NestDone, NestRoute,
    OffloadWorkers, ServingGeneration,
};
use crate::plane_driver::native_hook_bindings::Bindings;
use crate::plane_driver::port_admission::Pending;
use crate::plane_driver::port_hooks::tests::configured;
use crate::plane_driver::port_hooks::{Call, HookRecords, Invocation, Selected, Taps};
use crate::plane_driver::port_serve::Ran;
use crate::plane_driver::request_admission::{RequestAllocation, RequestRoutes};
use crate::refusal::ClientRefusal;
use busbar_plugin_sdk::kinds::hook::hook as abi;
use busbar_ports::hook::{HookAnswer, HookCall, HookPort, HookView};
use busbar_ports::{CallCx, FactVal};
use std::time::Duration;

struct NoChildren;
impl NestRoute for NoChildren {
    fn nest(&self, _: InvocationContext, _: Nest, _: NestDone) {
        panic!("a hook test nests no child")
    }
}

/// What happened, in order: each hook call by its hook's name, and each ask of the money.
type Order = Arc<Mutex<Vec<String>>>;

/// The facts one notification was shown.
type Shown = tokio::sync::mpsc::UnboundedSender<Vec<(u32, FactVal)>>;

/// One request as its session finds it on the native path: registered under its verified key,
/// its walk not resolved, its money not asked.
struct Request {
    pending: Pending,
    _admission: NativeInvocationAdmission,
}

fn out_of_budget() -> ClientRefusal {
    ClientRefusal {
        status: 402,
        code: busbar_plugin_sdk::fail::refused::R_BUDGET,
        text: "budget exhausted".into(),
    }
}

fn request(order: &Order) -> Request {
    request_refused(order, out_of_budget)
}

/// [`request`], whose monetary callback refuses with `refusal`.
fn request_refused(order: &Order, refusal: fn() -> ClientRefusal) -> Request {
    request_on(order, refusal, "seat")
}

/// [`request_refused`], served by the plane instance `instance`.
fn request_on(order: &Order, refusal: fn() -> ClientRefusal, instance: &str) -> Request {
    let core = Arc::new(
        KernelServices::new().with_workers(Arc::new(OffloadWorkers::new(
            tokio::runtime::Handle::current(),
            16,
        ))),
    );
    let caller = busbar_contract::services::Caller::for_test(
        Arc::from(instance),
        busbar_contract::kinds::codes::KindCode::Plane,
    );
    let admission = core.admit_native_invocation(&caller).unwrap();
    assert!(core.units().pre_admitted_for(
        41,
        &caller,
        crate::host_units::UnitRecord {
            principal: Some(Arc::new(busbar_contract::records::VirtualKey {
                id: "payer".into(),
                enabled: true,
                ..Default::default()
            })),
            depth: 0,
            delegate: None,
        }
    ));
    let context = InvocationContext::new(
        Arc::new(ServingGeneration::new(core, Arc::new(NoChildren))),
        caller,
        41,
    )
    .unwrap();
    let allocation = RequestAllocation::new(
        context,
        Arc::new(crate::cost::CostBasis::resolve_parts(
            None,
            0,
            &Default::default(),
        )),
        100,
    )
    .unwrap();
    let asked = Arc::clone(order);
    let pending = Pending::new(
        allocation,
        Arc::new(RequestRoutes::new(instance, None, None, None).unwrap()),
        None,
        move |_receipt| {
            asked.lock().unwrap().push("money".into());
            Err(refusal())
        },
    );
    Request {
        pending,
        _admission: admission,
    }
}

/// The session's effects on the native path: the pending admission, its invocation, and the
/// route's hooks when it has any.
struct Admitting<'a> {
    pending: &'a Pending,
    hooks: Option<Invocation>,
}
impl Effects for Admitting<'_> {
    fn admission(&self) -> Option<&Pending> {
        Some(self.pending)
    }
    fn invocation(&self) -> Option<&InvocationContext> {
        Some(self.pending.context())
    }
    fn hooks(&self) -> Option<&Invocation> {
        self.hooks.as_ref()
    }
    fn emit(&self, _: u64, _: &[u8]) {
        panic!("a request that was never paid for emits nothing")
    }
}

/// A hook that writes its name into the order on each decision it is asked for, then answers
/// `answer` (`Err`: it is down) after `delay`. A notification is not a decision: it is not
/// written into the order, and the facts it was shown are sent to `shown`.
struct Hook {
    name: &'static str,
    order: Order,
    answer: Result<HookAnswer, ()>,
    delay: Duration,
    shown: Option<Shown>,
}
impl Hook {
    fn answering(name: &'static str, order: &Order, answer: Result<HookAnswer, ()>) -> Self {
        Self {
            name,
            order: Arc::clone(order),
            answer,
            delay: Duration::ZERO,
            shown: None,
        }
    }
}
impl HookPort for Hook {
    fn points(&self) -> u32 {
        (1 << abi::POINT_ROUTE) | (1 << abi::POINT_REWRITE) | (1 << abi::POINT_NOTIFY)
    }
    fn facts(&self) -> u64 {
        0
    }
    fn on<'a>(&'a self, _: CallCx, point: u32, view: &'a HookView<'a>) -> HookCall<'a> {
        if point == abi::POINT_NOTIFY {
            if let Some(shown) = &self.shown {
                let facts = view
                    .signals
                    .iter()
                    .map(|(key, value)| {
                        (
                            *key,
                            match value {
                                FactRef::U(value) => FactVal::U(*value),
                                FactRef::Text(value) => FactVal::Text((*value).into()),
                            },
                        )
                    })
                    .collect();
                let _ = shown.send(facts);
            }
            return HookCall::Done(Ok(verdict(abi::VERB_ABSTAIN, None)));
        }
        self.order.lock().unwrap().push(self.name.into());
        if !self.delay.is_zero() {
            std::thread::sleep(self.delay);
        }
        HookCall::Done(match &self.answer {
            Ok(answer) => Ok(answer.clone()),
            Err(()) => Err(PortError::Refused {
                code: busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
                text: "the hook is down".into(),
                error: None,
            }),
        })
    }
}

fn verdict(verb: u32, reject_status: Option<u16>) -> HookAnswer {
    HookAnswer {
        verb,
        reject_status,
        order: Vec::new(),
        restrict: Vec::new(),
        message: None,
        rewrite: None,
    }
}

/// The route's selection: its rewrites, its gates and its response taps, and nothing else.
fn selecting(
    rewrites: Vec<Arc<Call>>,
    gates: Vec<Arc<Call>>,
    response: Vec<Arc<Call>>,
) -> Selected {
    Selected {
        rewrites: rewrites.into(),
        gates: gates.into(),
        policy: None,
        taps: Taps {
            response: response.into(),
            ..Taps::default()
        },
        key: None,
        budget: Vec::new(),
        rate_headroom: None,
        cost: Arc::new(crate::cost::CostBasis::resolve_parts(
            None,
            0,
            &Default::default(),
        )),
        reads: Arc::new(|_, _, _, _| Box::pin(async { Ok(()) })),
        counters: None,
        output: Arc::default(),
        allow_unread_output: false,
    }
}

/// A plane that answers its request itself (no FORWARD): the request's walk is the local one.
fn answering_locally() -> Plane {
    Plane {
        request: vec![It::Respond(200), It::End],
        rewrite_keys: vec!["messages".into()],
        ..Plane::default()
    }
}

/// One session of `plane` for `request`, on this task as a request's own session runs. `binder`:
/// the seat's frozen hook policy; `None` is a seat with no hook at all.
async fn serve(
    plane: &Plane,
    request: &Request,
    binder: Option<Arc<Bindings>>,
) -> Result<Ran, SessionError> {
    Box::pin(serve_keeping(plane, request, binder, None)).await
}

/// [`serve`], with the custody a refusal's hook records are handed to (`records`), as the
/// native path gives its session one for each request.
async fn serve_keeping(
    plane: &Plane,
    request: &Request,
    binder: Option<Arc<Bindings>>,
    records: Option<Arc<HookRecords>>,
) -> Result<Ran, SessionError> {
    Box::pin(serve_declaring(
        plane,
        request,
        binder,
        records,
        Arc::default(),
    ))
    .await
}

/// [`serve_keeping`], on a seat whose plane declared the usage classes `classes`.
async fn serve_declaring(
    plane: &Plane,
    request: &Request,
    binder: Option<Arc<Bindings>>,
    records: Option<Arc<HookRecords>>,
    classes: Arc<[busbar_ports::plane::UsageClass]>,
) -> Result<Ran, SessionError> {
    let effects = Admitting {
        pending: &request.pending,
        hooks: binder.map(|binder| Invocation {
            binder,
            principal: None,
            now_s: 1,
            classes,
            journal: None,
            unit: UnitKey::new(41),
            records,
        }),
    };
    let store = Store;
    let resolver = Resolver::new(&store, None);
    let refusals = CoreRefusals::new();
    let drive: Drive<'_> = Drive {
        resolver: &resolver,
        members: None,
        send: None,
        protocol: "test",
        refusals: &refusals,
        effects: &effects,
        books: &request.pending,
        carrier: None,
    };
    Box::pin(crate::plane_driver::port_serve::run_session(
        plane,
        &req(),
        b"{}",
        drive,
    ))
    .await
}

/// [`serve`] on a route whose hooks are `selected`.
async fn serve_hooked(
    plane: &Plane,
    request: &Request,
    selected: &Selected,
) -> Result<Ran, SessionError> {
    Box::pin(serve(
        plane,
        request,
        Some(bindings(selected, gov_state().await)),
    ))
    .await
}

fn ordered(order: &Order) -> Vec<String> {
    order.lock().unwrap().clone()
}

/// `hook`, configured by the operator under its own name: the name its records carry.
fn gate(hook: Hook) -> Arc<Call> {
    let name = hook.name;
    let mut call = configured(Arc::new(hook), PromptAccess::No, UserAccess::No);
    Arc::get_mut(&mut call).unwrap().name = Arc::from(name);
    call
}

/// RED before hooks ran on the native path: the money was asked first (the unit opened and
/// held) and the hook was heard afterwards, if at all.
///
/// A refusing hook refuses at its own status, in core's words, and NOTHING is charged: the
/// monetary callback never runs, no unit is admitted, and no effect is allowed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusing_hook_refuses_at_its_own_status_and_nothing_is_charged() {
    let order = Order::default();
    let request = request(&order);
    let refusing = gate(Hook::answering(
        "gate",
        &order,
        Ok(verdict(abi::VERB_REJECT, Some(409))),
    ));
    let result = Box::pin(serve_hooked(
        &answering_locally(),
        &request,
        &selecting(Vec::new(), vec![refusing], Vec::new()),
    ))
    .await;
    match result {
        Err(SessionError::HookRefused(refusal)) => {
            assert_eq!(refusal.status, 409, "the hook's own status");
            assert_eq!(refusal.text, "the request was refused by policy");
        }
        other => panic!("a refusing hook is the caller's refusal: {other:?}"),
    }
    assert_eq!(
        ordered(&order),
        ["gate"],
        "the hook spoke and the money was never asked"
    );
    assert!(request.pending.admitted().is_none(), "no unit was opened");
    assert!(!request.pending.context().effects_allowed());
}

/// RED before: see above. A hook that allows is heard BEFORE the money, and the money is then
/// asked exactly once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_that_allows_is_heard_before_the_money_and_the_money_is_asked_once() {
    let order = Order::default();
    let request = request(&order);
    let allowing = gate(Hook::answering(
        "gate",
        &order,
        Ok(verdict(abi::VERB_ABSTAIN, None)),
    ));
    let result = Box::pin(serve_hooked(
        &answering_locally(),
        &request,
        &selecting(Vec::new(), vec![allowing], Vec::new()),
    ))
    .await;
    match result {
        Err(SessionError::AdmissionRefused(refusal)) => assert_eq!(refusal.status, 402),
        other => panic!("the money's own answer is the request's: {other:?}"),
    }
    assert_eq!(ordered(&order), ["gate", "money"]);
}

/// RED before: see above. A hook the operator granted `prompt: rw` modifies the request: its
/// REWRITE is handed to the plane before the money is asked. One granted `ro` may look and
/// may not change: its REWRITE is dropped, and the request goes on unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_that_rewrites_changes_the_planes_request_before_the_money() {
    for (granted, applied) in [(PromptAccess::Rw, true), (PromptAccess::Ro, false)] {
        let order = Order::default();
        let request = request(&order);
        let rewriting = configured(
            Arc::new(Hook::answering(
                "rewrite",
                &order,
                Ok(HookAnswer {
                    rewrite: Some(REWRITTEN.to_vec()),
                    ..verdict(abi::VERB_REWRITE, None)
                }),
            )),
            granted,
            UserAccess::No,
        );
        let plane = answering_locally();
        let result = Box::pin(serve_hooked(
            &plane,
            &request,
            &selecting(vec![rewriting], Vec::new(), Vec::new()),
        ))
        .await;
        assert!(
            matches!(result, Err(SessionError::AdmissionRefused(_))),
            "{result:?}"
        );
        assert_eq!(ordered(&order), ["rewrite", "money"]);
        let rewrites = plane.rewrites.lock().unwrap().clone();
        if applied {
            assert_eq!(rewrites, [REWRITTEN.to_vec()]);
        } else {
            assert!(rewrites.is_empty(), "a hook granted `ro` rewrites nothing");
        }
    }
}

/// RED before: see above. A hook that fails or does not answer in time is handled as v1.5.5
/// handled it, by the operator's `on_error`, and in every case before the money:
/// `reject` refuses the request with v1.5.5's 503 and nothing is charged; `weighted` lets the
/// request go on as if the hook had no opinion; a fallback that answers decides in the failed
/// hook's place.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_that_fails_or_times_out_follows_the_operators_on_error_before_the_money() {
    let required = |hook: Hook, timeout: Duration| {
        let mut call = gate(hook);
        let held = Arc::get_mut(&mut call).unwrap();
        held.on_error = PolicyOnError::Reject;
        held.timeout = timeout;
        call
    };
    let unavailable = |result: Result<Ran, SessionError>| match result {
        Err(SessionError::HookRefused(refusal)) => {
            assert_eq!(refusal.status, 503);
            assert_eq!(
                refusal.text,
                "A required gate could not complete. Please retry shortly."
            );
        }
        other => panic!("a required hook that cannot decide refuses the request: {other:?}"),
    };

    // Down, and required.
    let order = Order::default();
    let request_down = request(&order);
    let down = required(
        Hook::answering("gate", &order, Err(())),
        Duration::from_secs(1),
    );
    unavailable(
        Box::pin(serve_hooked(
            &answering_locally(),
            &request_down,
            &selecting(Vec::new(), vec![down], Vec::new()),
        ))
        .await,
    );
    assert_eq!(ordered(&order), ["gate"], "nothing was charged");
    assert!(request_down.pending.admitted().is_none());

    // Too slow, and required: its answer, a refusal at 409, came too late to be the request's.
    let order = Order::default();
    let request_slow = request(&order);
    let slow = required(
        Hook {
            delay: Duration::from_millis(300),
            ..Hook::answering("gate", &order, Ok(verdict(abi::VERB_REJECT, Some(409))))
        },
        Duration::from_millis(20),
    );
    unavailable(
        Box::pin(serve_hooked(
            &answering_locally(),
            &request_slow,
            &selecting(Vec::new(), vec![slow], Vec::new()),
        ))
        .await,
    );
    // (The abandoned call may not even have started yet: only the money is asserted.)
    assert!(
        !ordered(&order).iter().any(|what| what == "money"),
        "nothing was charged"
    );
    assert!(request_slow.pending.admitted().is_none());

    // Down, and advisory (`on_error: weighted`): the request goes on to its money.
    let order = Order::default();
    let request_advisory = request(&order);
    let advisory = gate(Hook::answering("gate", &order, Err(())));
    let result = Box::pin(serve_hooked(
        &answering_locally(),
        &request_advisory,
        &selecting(Vec::new(), vec![advisory], Vec::new()),
    ))
    .await;
    assert!(
        matches!(result, Err(SessionError::AdmissionRefused(_))),
        "{result:?}"
    );
    assert_eq!(ordered(&order), ["gate", "money"]);

    // Down, with a fallback that refuses: the fallback's refusal is the request's.
    let order = Order::default();
    let request_fallback = request(&order);
    let mut primary = required(
        Hook::answering("gate", &order, Err(())),
        Duration::from_secs(1),
    );
    Arc::get_mut(&mut primary)
        .unwrap()
        .fallbacks
        .push(gate(Hook::answering(
            "fallback",
            &order,
            Ok(verdict(abi::VERB_REJECT, Some(451))),
        )));
    let result = Box::pin(serve_hooked(
        &answering_locally(),
        &request_fallback,
        &selecting(Vec::new(), vec![primary], Vec::new()),
    ))
    .await;
    match result {
        Err(SessionError::HookRefused(refusal)) => assert_eq!(refusal.status, 451),
        other => panic!("{other:?}"),
    }
    assert_eq!(ordered(&order), ["gate", "fallback"]);
}

/// The facts one response-stage notification is shown, or a panic when none arrives.
async fn response_stage(
    received: &mut tokio::sync::mpsc::UnboundedReceiver<Vec<(u32, FactVal)>>,
) -> Vec<(u32, FactVal)> {
    tokio::time::timeout(Duration::from_secs(2), received.recv())
        .await
        .expect("the response stage reaches its hook")
        .expect("the hook is still held")
}

/// RED before: see above. The response stage reaches its hook with v1.5.5's facts, on a request
/// that never reached its money: the status the caller was answered and why. A hook's own
/// refusal is `rejected_by_gate` at the hook's status (the completion that lets an audit hook
/// see a denial); a money refusal after the hooks allowed the request is `failed` at the
/// money's status. The notification is fired while the request still allows its hooks and is
/// delivered although the request's admission has ended by the time it runs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_response_stage_tells_its_hook_how_a_request_ended_before_or_at_its_money() {
    /// `S_RESPONSE_TOKENS_OUT` until hook 2.0 retired it: never sent.
    const RETIRED_TOKENS_OUT: u32 = 0x10B;
    for (verb, status, outcome, asked) in [
        (abi::VERB_REJECT, 409, "rejected_by_gate", vec!["gate"]),
        (abi::VERB_ABSTAIN, 402, "failed", vec!["gate", "money"]),
    ] {
        let order = Order::default();
        let request = request(&order);
        let (shown, mut received) = tokio::sync::mpsc::unbounded_channel();
        let deciding = gate(Hook::answering(
            "gate",
            &order,
            Ok(verdict(verb, Some(409))),
        ));
        let listening = gate(Hook {
            shown: Some(shown),
            ..Hook::answering("tap", &order, Ok(verdict(abi::VERB_ABSTAIN, None)))
        });
        let result = Box::pin(serve_hooked(
            &answering_locally(),
            &request,
            &selecting(Vec::new(), vec![deciding], vec![listening]),
        ))
        .await;
        assert!(result.is_err(), "{result:?}");
        assert_eq!(ordered(&order), asked);
        let facts = response_stage(&mut received).await;
        assert!(facts.contains(&(abi::S_STAGE, FactVal::U(abi::STAGE_RESPONSE))));
        assert!(facts.contains(&(abi::S_STATUS, FactVal::U(status))));
        assert!(facts.contains(&(abi::S_OUTCOME, FactVal::Text(outcome.into()))));
        assert!(
            !facts.iter().any(|(key, _)| *key == RETIRED_TOKENS_OUT),
            "the retired output-token fact is never sent"
        );
        assert!(
            received.try_recv().is_err(),
            "the response stage fires once ({outcome})"
        );
    }
}

/// A route with no hook is unchanged: its money is asked once, no hook is called, and nothing is
/// built for the feature (`run_pending_session` goes from the resolved walk straight to the
/// money: the stage is `None`). The same holds on a seat that has hooks for a route they are
/// not bound to. Green before and after: this is the behaviour the change must not move.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_with_no_hook_asks_its_money_once_and_calls_no_hook() {
    let order = Order::default();
    let request_plain = request(&order);
    let result = Box::pin(serve(&answering_locally(), &request_plain, None)).await;
    match result {
        Err(SessionError::AdmissionRefused(refusal)) => assert_eq!(refusal.status, 402),
        other => panic!("{other:?}"),
    }
    assert_eq!(ordered(&order), ["money"]);

    let order = Order::default();
    let request_elsewhere = request(&order);
    let elsewhere = gate(Hook::answering(
        "gate",
        &order,
        Ok(verdict(abi::VERB_REJECT, Some(409))),
    ));
    let binder = Arc::new(Bindings::selecting(
        vec![req().route + 1],
        "pool",
        &selecting(Vec::new(), vec![elsewhere], Vec::new()),
        gov_state().await,
    ));
    let result = Box::pin(serve(
        &answering_locally(),
        &request_elsewhere,
        Some(binder),
    ))
    .await;
    assert!(
        matches!(result, Err(SessionError::AdmissionRefused(_))),
        "{result:?}"
    );
    assert_eq!(
        ordered(&order),
        ["money"],
        "a hook bound to another route is not called for this one"
    );
}

/// The money's refusal of a unit it cannot state: `Unpriced`, as the native refusal map answers it
/// (`R_INVALID` at the unpriced status).
fn unstated() -> ClientRefusal {
    ClientRefusal {
        status: u16::try_from(crate::plane_driver::refusal_status(
            busbar_contract::caps::ReasonCode::Unpriced,
        ))
        .expect("an HTTP status"),
        code: busbar_plugin_sdk::fail::refused::R_INVALID,
        text: "the unit's money is unstated".into(),
    }
}

/// E:37 (MONEY). A native session whose money is unstated (the pending admission's money answers
/// `Unpriced`) is refused before the plane is handed any piece, and the caller hears nothing: the
/// plane's own answer stays buffered and is dropped, no unit is admitted, nothing is emitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_is_refused_while_its_money_is_unstated() {
    let order = Order::default();
    let request = request_refused(&order, unstated);
    let plane = Plane {
        request: vec![It::Respond(200), It::End],
        ..Plane::default()
    };
    match Box::pin(serve(&plane, &request, None)).await {
        Err(SessionError::AdmissionRefused(refusal)) => assert_eq!(refusal, unstated()),
        other => panic!("the unstated money refuses the session: {other:?}"),
    }
    assert_eq!(ordered(&order), ["money"], "the money was asked once");
    assert!(
        plane.piece_log.lock().unwrap().is_empty(),
        "no piece crossed to the plane"
    );
    assert!(
        request.pending.admitted().is_none(),
        "no unit was admitted, so nothing was emitted to the caller"
    );
}

/// The record host of [`a_native_record_write_waits_for_the_money_and_is_never_made_without_it`]:
/// each STORE it is asked to make goes into the order, as "store".
struct Recording(Order);
impl IntentHost for Recording {
    fn lookup<'a>(
        &'a self,
        _: Scope,
        _: u32,
        _: u32,
        _: &'a [u8],
        _: &'a mut Looked,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn store<'a>(
        &'a self,
        _: Scope,
        _: u32,
        _: u64,
        _: &'a [u8],
        _: &'a [u8],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        self.0.lock().unwrap().push("store".into());
        Box::pin(std::future::ready(Ok(())))
    }
    fn delete<'a>(&'a self, _: Scope, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn commit<'a>(
        &'a self,
        _: Scope,
        _: &'a [CommitOp<'a>],
    ) -> BoxFut<'a, Result<CommitOutcome, RecordsDenied>> {
        Box::pin(std::future::ready(Ok(CommitOutcome::Applied)))
    }
    fn work<'a>(
        &'a self,
        _: &'a crate::plane_driver::port_intents::WorkIntent<'a>,
    ) -> BoxFut<'a, WorkOutcome<'a>> {
        Box::pin(std::future::ready(WorkOutcome::unsupported()))
    }
    fn push<'a>(&'a self, _: u64, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn signal(&self, _: &[u8], _: Option<[u8; 32]>) {}
}

/// A native request's record write (the session record an opening message stores) is held by the
/// pending admission's screen: it is made only once the money admitted the request, so a request
/// the money refuses never writes. The money is asked first, and the write never follows a refusal.
#[tokio::test]
async fn a_native_record_write_waits_for_the_money_and_is_never_made_without_it() {
    let order = Order::default();
    let request = request(&order);
    let plane = Plane {
        request: vec![It::Store(b"session"), It::Respond(200), It::End],
        ..Plane::default()
    };
    let effects = Admitting {
        pending: &request.pending,
        hooks: None,
    };
    let host = Recording(Arc::clone(&order));
    // The verified caller: a caller-scoped write has a scope to be made in.
    let resolver = Resolver::new(&host, None).with_principal("payer", &[]);
    let refusals = CoreRefusals::new();
    let drive: Drive<'_> = Drive {
        resolver: &resolver,
        members: None,
        send: None,
        protocol: "test",
        refusals: &refusals,
        effects: &effects,
        books: &request.pending,
        carrier: None,
    };
    let result = Box::pin(crate::plane_driver::port_serve::run_session(
        &plane,
        &req(),
        b"{}",
        drive,
    ))
    .await;
    assert!(
        matches!(&result, Err(SessionError::AdmissionRefused(refusal)) if refusal.status == 402),
        "{result:?}"
    );
    assert_eq!(
        ordered(&order),
        ["money"],
        "the write waited for the money, and the refused request wrote nothing"
    );
}

/// A plane that sets a task's push target as plane-a2a does (2A-sec RULING 02:30 (c)): its request answer states
/// the PUSH_TARGET beside the TRUST check on the agent and nothing more; it answers its caller itself once the
/// trust word came (the target's answer ahead of it). Every piece it is handed is kept.
#[derive(Default)]
struct SettingPush {
    pieces: Mutex<Vec<(u32, Vec<u8>)>>,
}

impl SettingPush {
    /// The flags of the pieces core handed the plane, in order.
    fn handed(&self) -> Vec<u32> {
        self.pieces
            .lock()
            .unwrap()
            .iter()
            .map(|(flags, _)| *flags)
            .collect()
    }
}

impl Calls for SettingPush {
    type Session = Live;

    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<Live, PortError> {
        use busbar_plugin_sdk::plane::tag as plane;
        use busbar_plugin_sdk::records::{tag as g, Records, Reply, Writer as _};
        let mut recs = Reply::new();
        recs.put_text(g::H_METHOD, "POST").unwrap();
        recs.put_text(plane::PUSH_URL, "https://hook.example/cb")
            .unwrap();
        recs.put_text(plane::PUSH_REF, "task-1").unwrap();
        sink(PlaneOut::PushTarget {
            check: 6,
            flags: 0,
            ttl_s: 60,
            recs: Records::new(recs.as_bytes()),
        });
        sink(PlaneOut::Trust {
            check: 8,
            op: busbar_plugin_sdk::plane::TRUST_SERVES,
            party: "agent",
            item: None,
        });
        Ok(Live)
    }

    fn piece(
        &self,
        _: &mut Live,
        _: u32,
        _: u32,
        flags: u32,
        bytes: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.pieces.lock().unwrap().push((flags, bytes.to_vec()));
        if flags & busbar_plugin_sdk::plane::P_TRUST != 0 {
            play(&[It::Respond(200), It::End], sink);
        }
        Ok(())
    }

    fn rewrite(
        &self,
        _: &mut Live,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Ok(())
    }

    fn end(&self, _: Live, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Ok(())
    }

    fn probe(&self, _: &TargetIn<'_>, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<Live, PortError> {
        Err(nope())
    }

    fn render(
        &self,
        _: &PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(nope())
    }

    fn upstream(
        &self,
        _: &mut Live,
        _: &TargetIn<'_>,
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(nope())
    }
}

/// The intent host of [`a_request_refused_at_its_admission_leaves_no_push_target`]: the trust book serves the
/// agent, and each push target it is asked to write goes into the order, as "push_target set".
struct TargetHost(Order);
impl IntentHost for TargetHost {
    fn lookup<'a>(
        &'a self,
        _: Scope,
        _: u32,
        _: u32,
        _: &'a [u8],
        _: &'a mut Looked,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn store<'a>(
        &'a self,
        _: Scope,
        _: u32,
        _: u64,
        _: &'a [u8],
        _: &'a [u8],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn delete<'a>(&'a self, _: Scope, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn commit<'a>(
        &'a self,
        _: Scope,
        _: &'a [CommitOp<'a>],
    ) -> BoxFut<'a, Result<CommitOutcome, RecordsDenied>> {
        Box::pin(std::future::ready(Ok(CommitOutcome::Applied)))
    }
    fn push<'a>(&'a self, _: u64, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn signal(&self, _: &[u8], _: Option<[u8; 32]>) {}
    fn trust_serves(&self, _: &str, _: Option<(&str, Option<[u8; 32]>)>) -> u32 {
        busbar_plugin_sdk::plane::DISTRUST_NONE
    }
    fn push_target<'a>(
        &'a self,
        _: Option<crate::push::held::Setter<'a>>,
        _: u32,
        _: u64,
        _: &'a [u8],
    ) -> BoxFut<'a, Result<Option<Box<str>>, u32>> {
        self.0.lock().unwrap().push("push_target set".into());
        Box::pin(std::future::ready(Ok(Some("ref-1".into()))))
    }
    fn judge_push_target<'a>(
        &'a self,
        _: Option<crate::push::held::Setter<'a>>,
        _: u32,
        _: u64,
        _: &'a [u8],
    ) -> BoxFut<'a, Result<crate::push::held::JudgedTarget, u32>> {
        Box::pin(std::future::ready(Ok(
            crate::push::held::JudgedTarget::by_host(Some("ref-1")),
        )))
    }
    fn write_push_target(&self, _: crate::push::held::JudgedTarget) -> BoxFut<'_, Result<(), u32>> {
        self.0.lock().unwrap().push("push_target set".into());
        Box::pin(std::future::ready(Ok(())))
    }
}

/// [`SettingPush`] served on `request` against [`TargetHost`], under `binder`'s hooks (`None`: the route has none).
async fn serve_setting_push(
    plane: &SettingPush,
    request: &Request,
    order: &Order,
    binder: Option<Arc<Bindings>>,
) -> Result<Ran, SessionError> {
    let effects = Admitting {
        pending: &request.pending,
        hooks: binder.map(|binder| Invocation {
            binder,
            principal: None,
            now_s: 1,
            classes: Arc::default(),
            journal: None,
            unit: UnitKey::new(41),
            records: None,
        }),
    };
    let host = TargetHost(Arc::clone(order));
    let resolver = Resolver::new(&host, None).with_principal("payer", &[]);
    let refusals = CoreRefusals::new();
    let drive: Drive<'_> = Drive {
        resolver: &resolver,
        members: None,
        send: None,
        protocol: "test",
        refusals: &refusals,
        effects: &effects,
        books: &request.pending,
        carrier: None,
    };
    Box::pin(crate::plane_driver::port_serve::run_session(
        plane,
        &req(),
        b"{}",
        drive,
    ))
    .await
}

/// 2A-sec RULING 02:30 (c): the push target a plane states beside its trust check is judged at the screen and
/// answered there (P_PUSH, then P_TRUST), but written only at admission, with the request's other held writes. A
/// request refused at its admission, by the money (402) or by a hook (409), leaves no target: nothing was
/// written. Before, the screen refused the request (`HookPrerequisite`, 502), the a2a push deadlock of loop 40752.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_refused_at_its_admission_leaves_no_push_target() {
    use busbar_plugin_sdk::plane::{P_PUSH, P_TRUST};
    // The money refuses.
    let order = Order::default();
    let paid = request(&order);
    let plane = SettingPush::default();
    let result = Box::pin(serve_setting_push(&plane, &paid, &order, None)).await;
    assert!(
        matches!(&result, Err(SessionError::AdmissionRefused(refusal)) if refusal.status == 402),
        "{result:?}"
    );
    assert_eq!(plane.handed(), [P_PUSH, P_TRUST], "answered at the screen");
    assert_eq!(
        ordered(&order),
        ["money"],
        "the money was asked, and the refused request wrote no target"
    );

    // A hook refuses, before the money.
    let order = Order::default();
    let hooked = request(&order);
    let plane = SettingPush::default();
    let refusing = gate(Hook::answering(
        "gate",
        &order,
        Ok(verdict(abi::VERB_REJECT, Some(409))),
    ));
    let selected = selecting(Vec::new(), vec![refusing], Vec::new());
    let result = Box::pin(serve_setting_push(
        &plane,
        &hooked,
        &order,
        Some(bindings(&selected, gov_state().await)),
    ))
    .await;
    assert!(
        matches!(&result, Err(SessionError::HookRefused(refusal)) if refusal.status == 409),
        "{result:?}"
    );
    assert_eq!(plane.handed(), [P_PUSH, P_TRUST], "answered at the screen");
    assert_eq!(
        ordered(&order),
        ["gate"],
        "the hook refused, the money was never asked, and no target was written"
    );
    assert!(hooked.pending.admitted().is_none(), "no unit was opened");
}

/// What a refusal's custody was handed: each record's hook, its head, and whether it failed.
fn kept(records: &HookRecords) -> Vec<(String, busbar_kernel_audit::HookHead, bool)> {
    records
        .rows()
        .iter()
        .map(|row| (row.hook.as_str().to_owned(), row.head, row.failed))
        .collect()
}

/// RED before the refusal's custody took the stage's records: a hook that refused before the
/// money left no record naming it (the stage held its records for a unit that never opened and
/// dropped them with the request).
///
/// The refusal's own custody is handed the records of every hook that ran, in the order they
/// ran, the refusing hook's among them with the head `veto`. No unit is needed to hold them:
/// none was opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_refusal_before_the_money_hands_its_records_to_the_refusal() {
    let order = Order::default();
    let request = request(&order);
    let allowing = gate(Hook::answering(
        "first",
        &order,
        Ok(verdict(abi::VERB_ABSTAIN, None)),
    ));
    let refusing = gate(Hook::answering(
        "gate",
        &order,
        Ok(verdict(abi::VERB_REJECT, Some(409))),
    ));
    let records = Arc::new(HookRecords::default());
    // A rewrite is asked before the gates: `first` runs, then `gate` refuses.
    let result = Box::pin(serve_keeping(
        &answering_locally(),
        &request,
        Some(bindings(
            &selecting(vec![allowing], vec![refusing], Vec::new()),
            gov_state().await,
        )),
        Some(Arc::clone(&records)),
    ))
    .await;
    assert!(
        matches!(&result, Err(SessionError::HookRefused(refusal)) if refusal.status == 409),
        "{result:?}"
    );
    assert!(request.pending.admitted().is_none(), "no unit was opened");
    assert_eq!(ordered(&order), ["first", "gate"]);
    assert_eq!(
        kept(&records),
        [
            (
                "first".to_owned(),
                busbar_kernel_audit::HookHead::Pass,
                false
            ),
            (
                "gate".to_owned(),
                busbar_kernel_audit::HookHead::Veto,
                false
            ),
        ],
        "the refusal names the hook that refused"
    );
    assert_eq!(
        records.refused_by().as_deref(),
        Some("gate"),
        "the hook that refused, by its configured name"
    );
}

/// RED before, for the same reason: a request its hooks allowed and its money then refused
/// kept no record of the hooks that ran for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_money_refusal_after_the_hooks_keeps_the_records_of_the_hooks_that_ran() {
    let order = Order::default();
    let request = request(&order);
    let allowing = gate(Hook::answering(
        "gate",
        &order,
        Ok(verdict(abi::VERB_ABSTAIN, None)),
    ));
    let records = Arc::new(HookRecords::default());
    let result = Box::pin(serve_keeping(
        &answering_locally(),
        &request,
        Some(bindings(
            &selecting(Vec::new(), vec![allowing], Vec::new()),
            gov_state().await,
        )),
        Some(Arc::clone(&records)),
    ))
    .await;
    assert!(
        matches!(&result, Err(SessionError::AdmissionRefused(refusal)) if refusal.status == 402),
        "{result:?}"
    );
    assert_eq!(ordered(&order), ["gate", "money"]);
    assert_eq!(
        kept(&records),
        [(
            "gate".to_owned(),
            busbar_kernel_audit::HookHead::Pass,
            false
        )]
    );
    assert_eq!(records.refused_by(), None, "no hook refused: the money did");
}

/// One verified request on a route that opens no unit (its record says money none): registered
/// under its verified key, with no admission to resolve and no money to ask.
struct Unbilled {
    context: InvocationContext,
    records: Arc<HookRecords>,
    _admission: NativeInvocationAdmission,
}

fn unbilled_request(unit: u64) -> Unbilled {
    let core = Arc::new(
        KernelServices::new().with_workers(Arc::new(OffloadWorkers::new(
            tokio::runtime::Handle::current(),
            16,
        ))),
    );
    let caller = busbar_contract::services::Caller::for_test(
        Arc::from("seat"),
        busbar_contract::kinds::codes::KindCode::Plane,
    );
    let admission = core.admit_native_invocation(&caller).unwrap();
    assert!(
        core.units()
            .admitted_unbilled(
                unit,
                &caller,
                crate::host_units::UnitRecord {
                    principal: Some(Arc::new(busbar_contract::records::VirtualKey {
                        id: "caller".into(),
                        enabled: true,
                        ..Default::default()
                    })),
                    depth: 0,
                    delegate: None,
                },
                None,
            )
            .is_some(),
        "a verified request with no unit is registered once"
    );
    let context = InvocationContext::new(
        Arc::new(ServingGeneration::new(core, Arc::new(NoChildren))),
        caller,
        unit,
    )
    .unwrap();
    Unbilled {
        context,
        records: Arc::new(HookRecords::default()),
        _admission: admission,
    }
}

/// The session's effects on a route that opens no unit: no pending admission, the request's
/// invocation, and the route's hooks when it has any.
struct Unpaid<'a> {
    context: Option<&'a InvocationContext>,
    hooks: Option<Invocation>,
}
impl Effects for Unpaid<'_> {
    fn invocation(&self) -> Option<&InvocationContext> {
        self.context
    }
    fn hooks(&self) -> Option<&Invocation> {
        self.hooks.as_ref()
    }
    fn emit(&self, _: u64, _: &[u8]) {
        panic!("a request with no unit emits nothing to a line")
    }
}

/// The books of a session with no unit: nothing is billed.
struct NoBooks;
impl Books for NoBooks {
    fn ended(&self, _: Ending, _: &SessionUsage) {}
    fn audit(&self, _: &AuditRow) {}
}

/// One session of `plane` on a route that opens no unit. `request`: the verified request and
/// its invocation, `None` for a route with no hook (the listener hands such a route none).
async fn serve_unbilled(
    plane: &Plane,
    request: Option<&Unbilled>,
    binder: Option<Arc<Bindings>>,
) -> Result<Ran, SessionError> {
    let effects = Unpaid {
        context: request.map(|request| &request.context),
        hooks: binder.zip(request).map(|(binder, request)| Invocation {
            binder,
            principal: None,
            now_s: 1,
            classes: Arc::default(),
            journal: None,
            unit: UnitKey::new(request.context.unit()),
            records: Some(Arc::clone(&request.records)),
        }),
    };
    let store = Store;
    let resolver = Resolver::new(&store, None);
    let refusals = CoreRefusals::new();
    let drive: Drive<'_> = Drive {
        resolver: &resolver,
        members: None,
        send: None,
        protocol: "test",
        refusals: &refusals,
        effects: &effects,
        books: &NoBooks,
        carrier: None,
    };
    Box::pin(crate::plane_driver::port_serve::run_session(
        plane,
        &req(),
        b"{}",
        drive,
    ))
    .await
}

/// RED before a route that opens no unit ran its hooks: such a route with a hook bound was
/// left unmounted (its session was handed no invocation to call a hook under), so it could not
/// be served at all.
///
/// A refusing hook refuses at its own status, in core's words, and nothing runs after it: the
/// hook after it is not asked, the plane's answer is not released, and no effect is allowed.
/// The refusal names the hook that refused, with no unit to hold the record.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusing_hook_on_a_route_that_opens_no_unit_refuses_and_nothing_runs_after_it() {
    let order = Order::default();
    let request = unbilled_request(51);
    assert!(
        request.context.hooks_allowed(),
        "a verified request with no unit is shown to its route's hooks"
    );
    assert!(
        !request.context.effects_allowed(),
        "and is given no effect: it opened no unit"
    );
    // A rewrite is asked before the gates: the refusing hook is first, the other after it.
    let refusing = gate(Hook::answering(
        "gate",
        &order,
        Ok(verdict(abi::VERB_REJECT, Some(409))),
    ));
    let after = gate(Hook::answering(
        "after",
        &order,
        Ok(verdict(abi::VERB_ABSTAIN, None)),
    ));
    let result = Box::pin(serve_unbilled(
        &answering_locally(),
        Some(&request),
        Some(bindings(
            &selecting(vec![refusing], vec![after], Vec::new()),
            gov_state().await,
        )),
    ))
    .await;
    match result {
        Err(SessionError::HookRefused(refusal)) => {
            assert_eq!(refusal.status, 409, "the hook's own status");
            assert_eq!(refusal.text, "the request was refused by policy");
        }
        other => panic!("a refusing hook is the caller's refusal: {other:?}"),
    }
    assert_eq!(
        ordered(&order),
        ["gate"],
        "the hook after the refusal was never asked"
    );
    assert!(!request.context.effects_allowed());
    assert_eq!(
        kept(&request.records),
        [(
            "gate".to_owned(),
            busbar_kernel_audit::HookHead::Veto,
            false
        )],
        "the refusal's record names the hook, with no unit to hold it"
    );
    assert_eq!(request.records.refused_by().as_deref(), Some("gate"));
}

/// RED before, for the same reason. A hook that allows is heard, in the order a billed route
/// hears its hooks (each rewrite, then the gates), the plane then answers, and still no effect
/// is allowed and no money is asked: there is none to ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_that_opens_no_unit_hears_its_hooks_in_the_billed_order_and_is_served() {
    let order = Order::default();
    let request = unbilled_request(52);
    let rewrite = gate(Hook::answering(
        "rewrite",
        &order,
        Ok(verdict(abi::VERB_ABSTAIN, None)),
    ));
    let allowing = gate(Hook::answering(
        "gate",
        &order,
        Ok(verdict(abi::VERB_ABSTAIN, None)),
    ));
    let result = Box::pin(serve_unbilled(
        &answering_locally(),
        Some(&request),
        Some(bindings(
            &selecting(vec![rewrite], vec![allowing], Vec::new()),
            gov_state().await,
        )),
    ))
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert_eq!(ordered(&order), ["rewrite", "gate"]);
    assert!(!request.context.effects_allowed(), "it opened no unit");
    assert_eq!(
        kept(&request.records),
        [
            (
                "rewrite".to_owned(),
                busbar_kernel_audit::HookHead::Pass,
                false
            ),
            (
                "gate".to_owned(),
                busbar_kernel_audit::HookHead::Pass,
                false
            ),
        ]
    );
    assert_eq!(request.records.refused_by(), None);
}

/// A request with no unit can never be given one: no monetary allocation is built from its
/// invocation, so nothing can be charged or admitted under it; and its end closes it to hooks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_opens_no_unit_can_never_be_charged() {
    let request = unbilled_request(53);
    assert!(request.context.opens_no_unit());
    assert!(
        RequestAllocation::new(
            request.context.clone(),
            Arc::new(crate::cost::CostBasis::resolve_parts(
                None,
                0,
                &Default::default(),
            )),
            100,
        )
        .is_err(),
        "no money is asked under a request that opens no unit"
    );
    assert!(request.context.hooks_allowed());
    assert!(!request.context.effects_allowed());
    request.context.retire();
    assert!(!request.context.hooks_allowed());
}

/// Green before and after: a route that opens no unit and has no hook bound pays nothing for
/// the feature. Its session is handed no invocation, no stage is built and no hook is called;
/// the same holds on a seat whose hooks are bound to another route.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_route_that_opens_no_unit_and_has_no_hook_pays_nothing() {
    let result = Box::pin(serve_unbilled(&answering_locally(), None, None)).await;
    assert!(result.is_ok(), "{:?}", result.err());

    let order = Order::default();
    let elsewhere = gate(Hook::answering(
        "gate",
        &order,
        Ok(verdict(abi::VERB_REJECT, Some(409))),
    ));
    let binder = Arc::new(Bindings::selecting(
        vec![req().route + 1],
        "pool",
        &selecting(Vec::new(), vec![elsewhere], Vec::new()),
        gov_state().await,
    ));
    let request = unbilled_request(54);
    let result = Box::pin(serve_unbilled(
        &answering_locally(),
        Some(&request),
        Some(binder),
    ))
    .await;
    assert!(result.is_ok(), "{:?}", result.err());
    assert!(
        ordered(&order).is_empty(),
        "a hook bound to another route is not called for this one"
    );
    assert!(request.records.rows().is_empty());
}

/// A REWRITE of only the key the test planes declare rewritable (`messages`, D_REWRITE_KEY): core hands
/// it to the plane (F13G).
const REDACTED: &[u8] = br#"{"messages":["[REDACTED]"]}"#;
const REWRITTEN: &[u8] = br#"{"messages":["rewritten"]}"#;

/// A `prompt: rw` hook, configured as `rewrite` under the operator's `on_error`, that asks the
/// plane to take `to` in place of the request's conversation.
fn rewriter(order: &Order, to: &'static [u8], on_error: PolicyOnError) -> Arc<Call> {
    let mut call = configured(
        Arc::new(Hook::answering(
            "rewrite",
            order,
            Ok(HookAnswer {
                rewrite: Some(to.to_vec()),
                ..verdict(abi::VERB_REWRITE, None)
            }),
        )),
        PromptAccess::Rw,
        UserAccess::No,
    );
    let held = Arc::get_mut(&mut call).unwrap();
    held.name = Arc::from("rewrite");
    held.on_error = on_error;
    call
}

/// A plane that projects `conversation` and answers its request itself. `unfit`: it answers
/// R_INVALID to a rewrite (IF 8.6: the rewrite does not fit this request; the plane keeps the
/// original).
fn projecting(conversation: &'static [u8], unfit: bool) -> Plane {
    Plane {
        request: vec![It::Conversation(conversation), It::Respond(200), It::End],
        rewrite_unfit: unfit,
        rewrite_keys: vec!["messages".into()],
        ..Plane::default()
    }
}

/// One session of `plane` for `request` whose route runs `rewrites` then `gates`, keeping the
/// hooks' records.
async fn serve_recorded(
    plane: &Plane,
    request: &Request,
    rewrites: Vec<Arc<Call>>,
    gates: Vec<Arc<Call>>,
) -> (Result<Ran, SessionError>, Arc<HookRecords>) {
    let records = Arc::new(HookRecords::default());
    // A hook granted `prompt` is lent the conversation only once its read is durably recorded:
    // the seat's journal here confirms every amendment.
    let journal = crate::audit::amend::NodeAmendments::new();
    journal
        .bind(
            Some(Arc::new(Confirmed)),
            0,
            &crate::teller::Kernel::new().durability_token(),
        )
        .await
        .unwrap();
    let mut binder = Bindings::selecting(
        vec![req().route],
        "pool",
        &selecting(rewrites, gates, Vec::new()),
        gov_state().await,
    );
    binder.amendments = Arc::new(journal);
    let result = Box::pin(serve_keeping(
        plane,
        request,
        Some(Arc::new(binder)),
        Some(Arc::clone(&records)),
    ))
    .await;
    (result, records)
}

/// An audit journal sink that confirms every amendment at once.
struct Confirmed;
impl crate::audit::amend::AmendSink for Confirmed {
    fn sealed(
        &self,
        _: &crate::audit::amend::Amendment,
    ) -> Result<
        busbar_kernel_audit::amend::AmendCommit,
        busbar_kernel_audit::amend::AmendPersistError,
    > {
        Ok(Box::pin(async { Ok(()) }))
    }
}

/// Issue #460, DES-a2a-rq C1 (RED before: the stage skipped the plane's R_INVALID, so the request
/// went on, unredacted, to its money and upstream). A rewrite the plane cannot apply is the
/// rewriting hook's failure, and its `on_error: reject` refuses the request with the shared 503:
/// the original content goes no further, nothing is charged, and the hook's record says it failed
/// and modified nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rewrite_the_plane_cannot_apply_refuses_the_request_under_on_error_reject() {
    let order = Order::default();
    let request = request(&order);
    let plane = projecting(b"card 4111-1111", true);
    let (result, records) = Box::pin(serve_recorded(
        &plane,
        &request,
        vec![rewriter(&order, REDACTED, PolicyOnError::Reject)],
        Vec::new(),
    ))
    .await;
    match result {
        Err(SessionError::HookRefused(refusal)) => {
            assert_eq!(refusal.status, 503);
            assert_eq!(
                refusal.text,
                "A required gate could not complete. Please retry shortly."
            );
        }
        other => panic!("the unredacted request must be refused: {other:?}"),
    }
    assert_eq!(
        ordered(&order),
        ["rewrite"],
        "the original request went no further: the money was never asked"
    );
    assert!(request.pending.admitted().is_none(), "no unit was opened");
    assert!(plane.rewrites.lock().unwrap().is_empty());
    assert_eq!(
        kept(&records),
        [(
            "rewrite".to_owned(),
            busbar_kernel_audit::HookHead::Pass,
            true
        )],
        "the dropped rewrite is the hook's failure, never a modification"
    );
}

/// Aikido 1074606944 (RED before: the stage applied only the chain's terminal `on_error` to a
/// rewrite the plane could not apply, so the rewriting hook's named fallbacks never ran). A
/// rewrite the plane cannot apply is the rewriting hook's failure, handled as its error or
/// timeout is: its fallbacks are heard, then its `on_error`. A fallback that refuses refuses the
/// request even under an advisory `on_error`; a fallback that abstains keeps the original and the
/// terminal `on_error` then decides.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rewrite_the_plane_cannot_apply_is_answered_by_its_fallbacks_then_its_on_error() {
    let with_fallback = |order: &Order, on_error: PolicyOnError, answer: HookAnswer| {
        let mut call = rewriter(order, REDACTED, on_error);
        Arc::get_mut(&mut call)
            .unwrap()
            .fallbacks
            .push(gate(Hook::answering("fallback", order, Ok(answer))));
        call
    };

    // The fallback refuses: its refusal is the request's, though `on_error` alone would let the
    // original go on.
    let order = Order::default();
    let refused = request(&order);
    let plane = projecting(b"the original", true);
    let (result, records) = Box::pin(serve_recorded(
        &plane,
        &refused,
        vec![with_fallback(
            &order,
            PolicyOnError::Weighted,
            verdict(abi::VERB_REJECT, Some(451)),
        )],
        Vec::new(),
    ))
    .await;
    match result {
        Err(SessionError::HookRefused(refusal)) => assert_eq!(refusal.status, 451),
        other => panic!("the fallback's refusal is the request's: {other:?}"),
    }
    assert_eq!(
        ordered(&order),
        ["rewrite", "fallback"],
        "the fallback was heard and the money was never asked"
    );
    assert!(refused.pending.admitted().is_none(), "no unit was opened");
    assert!(plane.rewrites.lock().unwrap().is_empty());
    assert_eq!(
        kept(&records),
        [
            (
                "rewrite".to_owned(),
                busbar_kernel_audit::HookHead::Pass,
                true
            ),
            (
                "fallback".to_owned(),
                busbar_kernel_audit::HookHead::Veto,
                false
            ),
        ]
    );

    // The fallback abstains: the original is kept and the terminal `on_error: reject` refuses.
    let order = Order::default();
    let terminal = request(&order);
    let plane = projecting(b"the original", true);
    let (result, records) = Box::pin(serve_recorded(
        &plane,
        &terminal,
        vec![with_fallback(
            &order,
            PolicyOnError::Reject,
            verdict(abi::VERB_ABSTAIN, None),
        )],
        Vec::new(),
    ))
    .await;
    match result {
        Err(SessionError::HookRefused(refusal)) => {
            assert_eq!(refusal.status, 503);
            assert_eq!(
                refusal.text,
                "A required gate could not complete. Please retry shortly."
            );
        }
        other => panic!("the terminal on_error refuses the request: {other:?}"),
    }
    assert_eq!(ordered(&order), ["rewrite", "fallback"]);
    assert!(terminal.pending.admitted().is_none(), "no unit was opened");
    assert!(plane.rewrites.lock().unwrap().is_empty());
    assert_eq!(
        kept(&records),
        [
            (
                "rewrite".to_owned(),
                busbar_kernel_audit::HookHead::Pass,
                true
            ),
            (
                "fallback".to_owned(),
                busbar_kernel_audit::HookHead::Pass,
                false
            ),
        ]
    );

    // The fallback abstains under an advisory `on_error`: the original goes on to its money.
    let order = Order::default();
    let advisory = request(&order);
    let plane = projecting(b"the original", true);
    let (result, _) = Box::pin(serve_recorded(
        &plane,
        &advisory,
        vec![with_fallback(
            &order,
            PolicyOnError::Weighted,
            verdict(abi::VERB_ABSTAIN, None),
        )],
        Vec::new(),
    ))
    .await;
    assert!(
        matches!(result, Err(SessionError::AdmissionRefused(_))),
        "{result:?}"
    );
    assert_eq!(ordered(&order), ["rewrite", "fallback", "money"]);
    assert!(plane.rewrites.lock().unwrap().is_empty());
}

/// DES-a2a-rq C1, C2 (RED before on the record: the hook's REWRITE answer was written `modify`
/// before the plane answered). Under any other `on_error` the plane's original is kept and the
/// request goes on; the record says the hook failed and modified nothing. A rewrite the plane
/// applies is the one recorded `modify`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rewrite_is_recorded_as_a_modification_only_once_the_plane_applied_it() {
    let order = Order::default();
    let kept_original = request(&order);
    let plane = projecting(b"card 4111-1111", true);
    let (result, records) = Box::pin(serve_recorded(
        &plane,
        &kept_original,
        vec![rewriter(&order, REDACTED, PolicyOnError::Weighted)],
        Vec::new(),
    ))
    .await;
    assert!(
        matches!(result, Err(SessionError::AdmissionRefused(_))),
        "the original request goes on to its money: {result:?}"
    );
    assert_eq!(ordered(&order), ["rewrite", "money"]);
    assert!(plane.rewrites.lock().unwrap().is_empty());
    assert_eq!(
        kept(&records),
        [(
            "rewrite".to_owned(),
            busbar_kernel_audit::HookHead::Pass,
            true
        )],
        "the plane kept the original: no modification was made"
    );

    let order = Order::default();
    let applied = request(&order);
    let plane = projecting(b"card 4111-1111", false);
    let (result, records) = Box::pin(serve_recorded(
        &plane,
        &applied,
        vec![rewriter(&order, REDACTED, PolicyOnError::Weighted)],
        Vec::new(),
    ))
    .await;
    assert!(
        matches!(result, Err(SessionError::AdmissionRefused(_))),
        "{result:?}"
    );
    assert_eq!(*plane.rewrites.lock().unwrap(), [REDACTED.to_vec()]);
    assert_eq!(
        kept(&records),
        [(
            "rewrite".to_owned(),
            busbar_kernel_audit::HookHead::Modify,
            false
        )],
        "an applied rewrite is a modification"
    );
}

/// A `prompt: ro` gate that refuses (451) a request whose projected conversation carries its
/// needle, and has no opinion otherwise.
struct Screen(&'static [u8]);
impl HookPort for Screen {
    fn points(&self) -> u32 {
        1 << abi::POINT_ROUTE
    }
    fn facts(&self) -> u64 {
        abi::FB_WANTS_CONTENT
    }
    fn on<'a>(&'a self, _: CallCx, _: u32, view: &'a HookView<'a>) -> HookCall<'a> {
        let seen = view.conversation.unwrap_or_default();
        if seen.windows(self.0.len()).any(|w| w == self.0) {
            return HookCall::Done(Ok(verdict(abi::VERB_REJECT, Some(451))));
        }
        HookCall::Done(Ok(verdict(abi::VERB_ABSTAIN, None)))
    }
}

fn screen(needle: &'static [u8]) -> Arc<Call> {
    let mut call = configured(Arc::new(Screen(needle)), PromptAccess::Ro, UserAccess::No);
    let held = Arc::get_mut(&mut call).unwrap();
    held.name = Arc::from("screen");
    held.on_error = PolicyOnError::Reject;
    call
}

/// DES-a2a-rq C5 (green before and after: the order this change must keep). Core runs each
/// rewrite, then the gates, so a gate screens what would go upstream: the rewritten
/// conversation, never the caller's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gates_screen_the_rewritten_conversation() {
    let order = Order::default();
    let redacted = request(&order);
    let (result, _) = Box::pin(serve_recorded(
        &projecting(b"card 4111-1111", false),
        &redacted,
        vec![rewriter(&order, REDACTED, PolicyOnError::Reject)],
        vec![screen(b"4111")],
    ))
    .await;
    assert!(
        matches!(result, Err(SessionError::AdmissionRefused(_))),
        "the gate saw the redacted request and let it go on to its money: {result:?}"
    );

    let order = Order::default();
    let screened = request(&order);
    let (result, _) = Box::pin(serve_recorded(
        &projecting(b"card 4111-1111", false),
        &screened,
        vec![rewriter(&order, REDACTED, PolicyOnError::Reject)],
        vec![screen(b"REDACTED")],
    ))
    .await;
    match result {
        Err(SessionError::HookRefused(refusal)) => assert_eq!(refusal.status, 451),
        other => panic!("the gate refuses what would go upstream: {other:?}"),
    }
    assert_eq!(ordered(&order), ["rewrite"], "nothing was charged");
}

/// A gate that keeps the request fields (P_FIELD) each decision showed it, by name and text, and
/// abstains.
#[derive(Default)]
struct ShowsFields(Mutex<Vec<Vec<(String, String)>>>);
impl HookPort for ShowsFields {
    fn points(&self) -> u32 {
        1 << abi::POINT_ROUTE
    }
    fn facts(&self) -> u64 {
        0
    }
    fn on<'a>(&'a self, _: CallCx, _: u32, view: &'a HookView<'a>) -> HookCall<'a> {
        let shown = view
            .fields
            .iter()
            .map(|(name, value)| {
                let text = match value {
                    FactRef::U(n) => n.to_string(),
                    FactRef::Text(text) => (*text).to_owned(),
                };
                ((*name).to_owned(), text)
            })
            .collect();
        self.0.lock().unwrap().push(shown);
        HookCall::Done(Ok(verdict(abi::VERB_ABSTAIN, None)))
    }
}

/// The plane instance of the estimate tests: it declares the fixture sum, and no other test
/// serves on it.
const ESTIMATING: &str = "hfacts-estimating-seat";

/// A hook is shown the unit of work's estimate of each unit by name, generically: the operator's
/// expectation of a class (`expected.widgets`, `expected.gadgets`), the sum of its plane that adds them
/// (`expected.widget_points`, the count `units::total_of` gives the admission), and nothing for a class with neither. Each value
/// is the count's decimal text, and the hook hears it before the money is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_is_shown_the_unit_of_works_estimates_and_its_planes_sums_by_name() {
    crate::governance::units::install_unit_sums(vec![crate::governance::units::UnitSum {
        name: "widget_points".into(),
        plane: ESTIMATING.into(),
        fallback: false,
        classes: vec!["widgets".into(), "gadgets".into()].into_boxed_slice(),
    }])
    .expect("the fixture sum installs");
    let declared = |class: &str, expected_units| busbar_ports::plane::UsageClass {
        class: class.into(),
        expected_units,
    };
    let classes: Arc<[busbar_ports::plane::UsageClass]> = Arc::from(vec![
        declared("widgets", Some(7.0)),
        declared("gadgets", Some(2.5)),
        declared("sprockets", None),
    ]);
    let plane = Plane {
        classes: &["widgets", "gadgets", "sprockets"],
        request: vec![It::Respond(200), It::End],
        ..Plane::default()
    };
    let order = Order::default();
    let request = request_on(&order, out_of_budget, ESTIMATING);
    let shows = Arc::new(ShowsFields::default());
    let mut gate = configured(
        Arc::clone(&shows) as Arc<dyn HookPort>,
        PromptAccess::No,
        UserAccess::No,
    );
    Arc::get_mut(&mut gate).unwrap().name = Arc::from("gate");
    let selected = selecting(Vec::new(), vec![gate], Vec::new());
    let result = Box::pin(serve_declaring(
        &plane,
        &request,
        Some(bindings(&selected, gov_state().await)),
        None,
        classes,
    ))
    .await;
    match result {
        Err(SessionError::AdmissionRefused(refusal)) => assert_eq!(refusal.status, 402),
        other => panic!("the money's own answer is the request's: {other:?}"),
    }
    let shown = shows.0.lock().unwrap().clone();
    assert_eq!(shown.len(), 1, "the gate decided once: {shown:?}");
    let expected: Vec<(&str, &str)> = shown[0]
        .iter()
        .filter(|(name, _)| name.starts_with("expected."))
        .map(|(name, value)| (name.as_str(), value.as_str()))
        .collect();
    assert_eq!(
        expected,
        [
            ("expected.widgets", "7"),
            ("expected.gadgets", "2.5"),
            ("expected.widget_points", "9.5"),
        ],
        "every estimated class and the sum over them, by name: {shown:?}"
    );
}

/// INTERFACE-MOVE row 25, tied to BUSBAR-3174: the hook stage is shown a FORWARD's walk only
/// (`port_hooks::stage::enforce` reads the wants of a FORWARD), so an answer-first walk (the wants
/// stated beside an RV_ACCEPT, no FORWARD) can never be shown to a route's hooks. Validation refuses
/// a media route that hooks reach (BUSBAR-3174, `config_validate::media_hooks`); should one reach a
/// session anyway, its answer-first walk is refused before any hook is heard, before its walk
/// resolves and before any money: hooks are never skipped for a walk they were not shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_first_walk_on_a_hooked_route_is_refused_before_any_hook_or_money() {
    let order = Order::default();
    let request = request(&order);
    let allowing = gate(Hook::answering(
        "gate",
        &order,
        Ok(verdict(abi::VERB_ABSTAIN, None)),
    ));
    let accepting = Plane {
        request: vec![
            It::Rendezvous(busbar_plugin_sdk::plane::RV_ACCEPT),
            It::Want(W_MEMBER, "m"),
        ],
        media: true,
        ..Plane::default()
    };
    let result = Box::pin(serve_hooked(
        &accepting,
        &request,
        &selecting(Vec::new(), vec![allowing], Vec::new()),
    ))
    .await;
    assert!(
        matches!(result, Err(SessionError::HookPrerequisite)),
        "{result:?}"
    );
    assert!(
        ordered(&order).is_empty(),
        "no hook was heard and the money was never asked: {:?}",
        ordered(&order)
    );
    assert!(request.pending.admitted().is_none(), "no unit was opened");
}

/// F13G (SECURITY, Z2-35 old-key bypass; RED before: core handed a hook's REWRITE to the plane as
/// opaque bytes, so a top-level key the plane never declared, an old key the plane no longer reads
/// included, reached it and the plane applied what it understood of the rest). Core refuses, before
/// the plane is called, a REWRITE that is not one JSON object or whose top-level keys are not all
/// ones the plane declared rewritable (D_REWRITE_KEY): the rewriting hook's failure, so its
/// `on_error: reject` refuses the request with the shared 503, the plane is never handed the body,
/// nothing is charged, and the hook's record says it failed and modified nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rewrite_naming_a_key_the_plane_did_not_declare_is_refused_before_the_plane() {
    for body in [
        &br#"{"messages":["[REDACTED]"],"tools":[]}"#[..],
        &br#"{"tools":[]}"#[..],
        &br#"["[REDACTED]"]"#[..],
        &br#"{"messages":["[REDACTED]"]} {"tools":[]}"#[..],
    ] {
        let order = Order::default();
        let request = request(&order);
        let plane = projecting(b"card 4111-1111", false);
        let (result, records) = Box::pin(serve_recorded(
            &plane,
            &request,
            vec![rewriter(&order, body, PolicyOnError::Reject)],
            Vec::new(),
        ))
        .await;
        let shown = String::from_utf8_lossy(body);
        match result {
            Err(SessionError::HookRefused(refusal)) => assert_eq!(refusal.status, 503, "{shown}"),
            other => panic!("{shown}: an undeclared key refuses the request: {other:?}"),
        }
        assert_eq!(ordered(&order), ["rewrite"], "{shown}: nothing was charged");
        assert!(
            request.pending.admitted().is_none(),
            "{shown}: no unit was opened"
        );
        assert!(
            plane.rewrites.lock().unwrap().is_empty(),
            "{shown}: the plane was never handed the body"
        );
        assert_eq!(
            kept(&records),
            [(
                "rewrite".to_owned(),
                busbar_kernel_audit::HookHead::Pass,
                true
            )],
            "{shown}: the refused rewrite is the hook's failure, never a modification"
        );
    }
}

/// One session of a route whose only gate is `gate`, with every registered code it logged.
async fn serve_gated_logging(
    gate: Arc<Call>,
    request: &Request,
) -> (
    Result<Ran, SessionError>,
    crate::plane_driver::port_hooks::tests::Diags,
) {
    use tracing::instrument::WithSubscriber as _;
    let diags = crate::plane_driver::port_hooks::tests::Diags::default();
    let result = Box::pin(serve_hooked(
        &answering_locally(),
        request,
        &selecting(Vec::new(), vec![gate], Vec::new()),
    ))
    .with_subscriber(diags.subscriber())
    .await;
    (result, diags)
}

/// BUSBAR-5019: a decision gate that rejects is logged under its code, and the caller is refused
/// at the gate's own status in core's sanitized words; nothing is charged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn err_busbar_5019_a_rejecting_gate_logs_its_code_and_refuses_at_its_status() {
    use crate::diagnostics::DECISION_GATE_REJECTED as CODE;
    let order = Order::default();
    let request = request(&order);
    let (result, diags) = serve_gated_logging(
        gate(Hook::answering(
            "err5019-gate",
            &order,
            Ok(verdict(abi::VERB_REJECT, Some(409))),
        )),
        &request,
    )
    .await;
    match result {
        Err(SessionError::HookRefused(refusal)) => {
            assert_eq!(refusal.status, 409, "the gate's own status");
            assert_eq!(refusal.text, "the request was refused by policy");
        }
        other => panic!("a rejecting gate is the caller's refusal: {other:?}"),
    }
    assert_eq!(CODE.banner().to_string(), "BUSBAR-5019");
    assert_eq!(
        diags.of(&CODE),
        vec![tracing::Level::DEBUG],
        "{:?}",
        diags.codes()
    );
    assert_eq!(ordered(&order), ["err5019-gate"], "nothing was charged");
}

/// BUSBAR-5005 on the request path: a required (`on_error: reject`) gate that is down is logged
/// under its code at WARN and the caller is refused with the documented 503.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn err_busbar_5005_a_down_required_gate_warns_its_code_and_refuses_503() {
    use crate::diagnostics::ROUTING_POLICY_FAILED_ON_ERROR_FALLBACK as CODE;
    let order = Order::default();
    let request = request(&order);
    let mut down = gate(Hook::answering("err5005-session-gate", &order, Err(())));
    Arc::get_mut(&mut down).unwrap().on_error = PolicyOnError::Reject;
    let (result, diags) = serve_gated_logging(down, &request).await;
    match result {
        Err(SessionError::HookRefused(refusal)) => {
            assert_eq!(refusal.status, 503);
            assert_eq!(
                refusal.text,
                "A required gate could not complete. Please retry shortly."
            );
        }
        other => panic!("a required gate that is down refuses the request: {other:?}"),
    }
    assert_eq!(
        diags.of(&CODE),
        vec![tracing::Level::WARN],
        "{:?}",
        diags.codes()
    );
}

/// BUSBAR-5006 on the request path: a required gate past its timeout is logged under the deadline
/// code at WARN and the caller is refused with the documented 503.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn err_busbar_5006_a_slow_required_gate_warns_its_code_and_refuses_503() {
    use crate::diagnostics::ROUTING_POLICY_DEADLINE_EXCEEDED as CODE;
    let order = Order::default();
    let request = request(&order);
    let mut slow = gate(Hook {
        delay: Duration::from_millis(300),
        ..Hook::answering(
            "err5006-session-gate",
            &order,
            Ok(verdict(abi::VERB_ABSTAIN, None)),
        )
    });
    let held = Arc::get_mut(&mut slow).unwrap();
    held.on_error = PolicyOnError::Reject;
    held.timeout = Duration::from_millis(20);
    let (result, diags) = serve_gated_logging(slow, &request).await;
    match result {
        Err(SessionError::HookRefused(refusal)) => assert_eq!(refusal.status, 503),
        other => panic!("a required gate past its timeout refuses the request: {other:?}"),
    }
    assert_eq!(
        diags.of(&CODE),
        vec![tracing::Level::WARN],
        "{:?}",
        diags.codes()
    );
}

/// BUSBAR-5019: a decision gate that rejects refuses the request at its own status, and the rejection is
/// logged once under 5019 naming the gate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decision_gate_reject_logs_busbar_5019() {
    let (lines, _guard) = crate::tests::diag_lines::record();
    let order = Order::default();
    let request = request(&order);
    let refusing = gate(Hook::answering(
        "errk2-gate-5019",
        &order,
        Ok(verdict(abi::VERB_REJECT, Some(409))),
    ));
    let result = Box::pin(serve_hooked(
        &answering_locally(),
        &request,
        &selecting(Vec::new(), vec![refusing], Vec::new()),
    ))
    .await;
    match result {
        Err(SessionError::HookRefused(refusal)) => assert_eq!(refusal.status, 409),
        other => panic!("a rejecting gate refuses the request: {other:?}"),
    }
    let logged = lines.with("BUSBAR-5019");
    assert_eq!(logged.len(), 1, "{:?}", lines.all());
    assert!(logged[0].text.contains("errk2-gate-5019"), "{logged:?}");
}

/// BUSBAR-5022: the member set's routing policy rejecting the request refuses it at the policy's status, and
/// the rejection is logged once under 5022 naming the policy's hook.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_routing_policy_reject_logs_busbar_5022() {
    let (lines, _guard) = crate::tests::diag_lines::record();
    let order = Order::default();
    let request = request(&order);
    let mut selected = selecting(Vec::new(), Vec::new(), Vec::new());
    selected.policy = Some(gate(Hook::answering(
        "errk2-policy-5022",
        &order,
        Ok(verdict(abi::VERB_REJECT, Some(409))),
    )));
    let result = Box::pin(serve_hooked(&answering_locally(), &request, &selected)).await;
    match result {
        Err(SessionError::HookRefused(refusal)) => assert_eq!(refusal.status, 409),
        other => panic!("a rejecting routing policy refuses the request: {other:?}"),
    }
    let logged = lines.with("BUSBAR-5022");
    assert_eq!(logged.len(), 1, "{:?}", lines.all());
    assert!(logged[0].text.contains("errk2-policy-5022"), "{logged:?}");
    assert!(
        lines.with("BUSBAR-5019").is_empty(),
        "a policy's rejection is not a gate's"
    );
}

/// BUSBAR-6021: a hook REWRITE naming a key its plane did not declare rewritable is refused before the plane:
/// the plane is never handed the body, the refusal counter moves once, and one warning carries 6021 and the
/// hook's name (never the body).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_rewrite_naming_an_undeclared_key_is_refused_before_the_plane_with_busbar_6021() {
    let meter = crate::plane_driver::port_hooks::tests::Meter::default();
    let _recorder = metrics::set_default_local_recorder(&meter);
    let (lines, _guard) = crate::tests::diag_lines::record();
    let order = Order::default();
    let request = request(&order);
    let plane = projecting(b"card 4111-1111", false);
    let mut call = rewriter(
        &order,
        br#"{"messages":["[REDACTED]"],"tools":[]}"#,
        PolicyOnError::Reject,
    );
    Arc::get_mut(&mut call).unwrap().name = Arc::from("errk2-rewrite-6021");
    let (result, _records) =
        Box::pin(serve_recorded(&plane, &request, vec![call], Vec::new())).await;
    match result {
        Err(SessionError::HookRefused(refusal)) => assert_eq!(refusal.status, 503),
        other => panic!("an undeclared key refuses the request: {other:?}"),
    }
    assert!(
        plane.rewrites.lock().unwrap().is_empty(),
        "nothing reached the plane"
    );
    assert_eq!(
        meter.get(&format!(
            "{}{{}}",
            crate::snapshot::HOOK_REWRITE_REFUSED_TOTAL
        )),
        1,
        "the refusal is counted once"
    );
    let logged = lines.with("BUSBAR-6021");
    assert_eq!(logged.len(), 1, "{:?}", lines.all());
    assert_eq!(logged[0].level, tracing::Level::WARN);
    assert!(logged[0].text.contains("errk2-rewrite-6021"), "{logged:?}");
    assert!(!logged[0].text.contains("REDACTED"), "never the body");
}
