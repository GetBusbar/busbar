// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A BUDGET OF A UNIT IS HARD FOR REAL TRAFFIC (design d, row S8). Each test drives whole
//! sessions over the port ([`super::run_session`]) through a real pending admission whose money is
//! the real [`PlaneMoney`] over a real [`GovState`]: the scripted plane FORWARDs, the operator's
//! expectation (`expected_units`) is the estimate, the request's one admission reserves it on the
//! group's `{ budget: N, of: widget_points, per: month }` (a made-up sum, on a plane name only
//! these tests use), the far end answers, the plane states its LEDGER, and the unit is settled as
//! the listener settles it (`port_mount::Settle`). The window is read under the bucket's shard
//! guard: the settled count of the sum and the live holds on it.

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use busbar_contract::count::Count;
use busbar_contract::records::{ScopeRef, VirtualKey};
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::plane::{FROM_CORE, RV_ACCEPT, W_MEMBER, W_STREAM};
use busbar_ports::plane::{PlaneIn, PlaneOut, TargetIn, UsageClass};
use busbar_ports::{FactRef, PortError};

use super::{Drive, Ran};
use crate::config::groups::{GroupCfg, LimitCfg};
use crate::cost::CostBasis;
use crate::governance::unit_window::CellKey;
use crate::governance::units::{install_unit_sums, UnitSum};
use crate::governance::{budget_window, whole_count, GovState};
use crate::host_services::{
    InvocationContext, KernelServices, NativeInvocationAdmission, Nest, NestDone, NestRoute,
    ServingGeneration,
};
use crate::plane_driver::port::Unit;
use crate::plane_driver::port_admission::{AdmittedUnit, Pending};
use crate::plane_driver::port_billing::end_of;
use crate::plane_driver::port_intents::{IntentHost, Looked, Resolver, WorkIntent, WorkOutcome};
use crate::plane_driver::port_money::PortMoney;
use crate::plane_driver::port_session::{Calls, Effects, SessionError, UpExchange, UsageMetadata};
use crate::plane_driver::port_upstream::{
    Candidate, Failure, Members, RoutedHold, SendFailed, TargetIdentity, UpOpen, UpReply, UpSend,
    Wants, Whole,
};
use crate::plane_driver::request_admission::{
    AdmittedRequest, RequestAllocation, RequestMemberSetReceipt, RequestRoutes, RequestWalk,
};
use crate::plane_driver::usage::{estimate_of_default, UnitEstimates};
use crate::plane_driver::{CoreAudit, EndPost, FeeRefund, PlaneMoney};
use crate::plugin_records::{CommitOp, CommitOutcome, RecordsDenied, Scope};
use crate::refusal::{ClientRefusal, CoreRefusals};
use crate::registry::Generation;
use crate::teller::{Ended, UnitCtx};

/// The plane instance: the sum's declaring plane and the seat's name, unique to these tests.
const INSTANCE: &str = "s8reserveseat";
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

/// The plane's declared classes, in its declaration's order: a count's class indexes them.
fn classes() -> Arc<[String]> {
    Arc::from(vec!["widgets".to_string(), "gadgets".to_string()])
}

fn n(count: u64) -> Count {
    whole_count(count)
}

// ---------------------------------------------------------------------------------------------
// The scripted plane. A request's body states `<actual>`: the plane FORWARDs to member `m` and states `actual` widgets used
// (the operator's expectation of `widgets` is [`Plane::expecting`], the plane's declared `expected_units`).
// ---------------------------------------------------------------------------------------------

/// One session: what it stated and how many far-end pieces it has answered.
struct Live {
    actual: u64,
    pieces: u32,
    /// An answer-first session ([`ANSWER_FIRST`]): what its plane answers to core's first piece after admission.
    then: Option<Then>,
}

/// A request body that makes the session answer first (INTERFACE-MOVE row 25): its `request` answer accepts the
/// caller's offer (RV_ACCEPT on exchange 1) and states the walk's member `m` beside it, no FORWARD, and the rest
/// of the body names what the plane answers to core's first piece after the unit is admitted (the accept's
/// P_RV_FAILED: these tests hold no media service).
const ANSWER_FIRST: &[u8] = b"accept ";

/// What an answer-first session's plane answers after its unit was admitted on the accept's walk.
#[derive(Clone, Copy)]
enum Then {
    /// `restate`: another accept with the walk's wants beside it (its member `m` again).
    Restate,
    /// `forward <member>`: the deferred FORWARD, naming `member`.
    Forward(&'static str),
    /// `forward m stream`: the deferred FORWARD naming `m` again, with W_STREAM 1 the accept did not state.
    ForwardStream,
}

impl Then {
    fn of(rest: &[u8]) -> Self {
        match rest {
            b"restate" => Self::Restate,
            b"forward m" => Self::Forward("m"),
            b"forward p" => Self::Forward("p"),
            b"forward m stream" => Self::ForwardStream,
            // A member text no operator name is: 300 bytes (leaked, a test's one string).
            b"forward long" => Self::Forward(Box::leak("x".repeat(300).into_boxed_str())),
            _ => panic!("an answer-first fixture body names what follows"),
        }
    }
}

struct Plane {
    gov: Arc<GovState>,
    /// The window (settled, reserved) as each `upstream` call found it, in call order.
    upstreams: Mutex<Vec<(Count, Count)>>,
    /// The money held on the group's monthly spend budget as each `upstream` call found it, in minor units.
    monies: Mutex<Vec<i64>>,
    /// The operator's expectation of `widgets` (`<plane>.expected_units.widgets`); `None`: none stated.
    expected: Mutex<Option<u64>>,
}

impl Plane {
    /// The operator states `count` as the expectation of `widgets` (or none).
    fn expecting(&self, count: Option<u64>) {
        *self.expected.lock().unwrap() = count;
    }

    fn upstreams(&self) -> Vec<(Count, Count)> {
        self.upstreams.lock().unwrap().clone()
    }
}

fn stated(body: &[u8]) -> u64 {
    let text = std::str::from_utf8(body).expect("a fixture body is text");
    text.trim()
        .parse()
        .expect("a fixture body states one count")
}

/// The plane's LEDGER row: the request's total so far of `actual` widgets, in millionths.
fn usage(actual: u64, sink: &mut dyn FnMut(PlaneOut<'_>)) {
    sink(PlaneOut::Ledger {
        thing: "widgets",
        total_micros: actual * 1_000_000,
    });
}

fn refused() -> PortError {
    PortError::Refused {
        code: 1,
        text: "no".into(),
        error: None,
    }
}

impl Calls for Plane {
    type Session = Live;

    /// Every route takes up to two media sessions (RV_ACCEPT), no remote leg: only the answer-first sessions state one.
    fn route_media(&self, _: u32) -> crate::plane_driver::port_session::MediaRule {
        crate::plane_driver::port_session::MediaRule::Declared(busbar_ports::plane::RouteMedia {
            accepts: 2,
            flags: 0,
        })
    }

    fn usage_metadata(&self) -> UsageMetadata {
        let declared: Vec<UsageClass> = ["widgets", "gadgets"]
            .into_iter()
            .map(|class| UsageClass {
                class: class.into(),
                expected_units: if class == "widgets" {
                    self.expected.lock().unwrap().map(|count| count as f64)
                } else {
                    None
                },
            })
            .collect();
        (0, declared.into())
    }

    fn request(
        &self,
        _: &PlaneIn<'_>,
        body: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<Live, PortError> {
        if let Some(rest) = body.strip_prefix(ANSWER_FIRST) {
            sink(PlaneOut::Rendezvous {
                exchange: 1,
                flags: RV_ACCEPT,
                description: "caller-offer",
            });
            sink(PlaneOut::Want(W_MEMBER, FactRef::Text("m")));
            return Ok(Live {
                actual: 0,
                pieces: 0,
                then: Some(Then::of(rest)),
            });
        }
        let actual = stated(body);
        sink(PlaneOut::Forward { stream: false });
        sink(PlaneOut::Want(W_MEMBER, FactRef::Text("m")));
        Ok(Live {
            actual,
            pieces: 0,
            then: None,
        })
    }

    fn piece(
        &self,
        live: &mut Live,
        from: u32,
        _: u32,
        _: u32,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        // An answer-first session answers core's first piece after its admission as its body said.
        if from == FROM_CORE {
            match live.then.take() {
                Some(Then::Restate) => {
                    sink(PlaneOut::Rendezvous {
                        exchange: 2,
                        flags: RV_ACCEPT,
                        description: "caller-offer",
                    });
                    sink(PlaneOut::Want(W_MEMBER, FactRef::Text("m")));
                }
                Some(Then::Forward(member)) => {
                    sink(PlaneOut::Forward { stream: false });
                    sink(PlaneOut::Want(W_MEMBER, FactRef::Text(member)));
                }
                Some(Then::ForwardStream) => {
                    sink(PlaneOut::Forward { stream: false });
                    sink(PlaneOut::Want(W_MEMBER, FactRef::Text("m")));
                    sink(PlaneOut::Want(W_STREAM, FactRef::U(1)));
                }
                // Core's own pieces (the walk exhausted) are answered with nothing: core renders.
                None => {}
            }
            return Ok(());
        }
        live.pieces += 1;
        match live.pieces {
            // The HEAD: the request's total so far (a LEDGER row is a running total, never a delta).
            1 => usage(live.actual, sink),
            // The BODY: nothing.
            2 => {}
            // The END: the whole reply and the final total, the same row again (it changes nothing: the latest
            // total per thing is kept, never added).
            _ => {
                sink(PlaneOut::Respond { status: 200 });
                sink(PlaneOut::Body(b"ok"));
                sink(PlaneOut::End);
                usage(live.actual, sink);
            }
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
        Err(refused())
    }

    fn render(
        &self,
        _: &PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(refused())
    }

    fn upstream(
        &self,
        _: &mut Live,
        _: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.upstreams.lock().unwrap().push(used(&self.gov));
        self.monies.lock().unwrap().push(held_money(&self.gov));
        sink(PlaneOut::UpMethod("POST"));
        sink(PlaneOut::UpPath("/p"));
        sink(PlaneOut::UpEnd);
        Ok(())
    }
}

fn req() -> PlaneIn<'static> {
    PlaneIn {
        route: 1,
        flags: 0,
        auth: 1,
        method: "POST",
        path: "/x",
        query: "",
        headers: &[],
        identity: &[],
        request_id: 1,
        carrier: 0,
        work: "",
        ticket_record: &[],
    }
}

// ---------------------------------------------------------------------------------------------
// The walk, its far end, the records the session's intents would use.
// ---------------------------------------------------------------------------------------------

fn candidate(member: &str) -> Candidate {
    Candidate {
        member_set: "m".into(),
        qualified_member: member.into(),
        identity: TargetIdentity::Registration,
        resource: None,
        upstream: member.into(),
        provider: "{}".into(),
        base_path: "/v1".into(),
        flags: 0,
        params: Vec::new(),
    }
}

/// The admitted request's walk over `queue`, in order.
struct Walk {
    queue: VecDeque<Candidate>,
    request: Option<RequestWalk>,
    failed: usize,
    /// The walk chooses its first member before the money is asked, as the egress walk does: the
    /// member at the head of the queue.
    chooses: bool,
    /// Whether the member was chosen while the request was not yet admitted (`None`: never chosen).
    chose_unadmitted: Option<bool>,
    admitted: bool,
}

impl Members for Walk {
    fn request_walk(&self) -> Option<&RequestWalk> {
        self.request.as_ref()
    }
    fn select_request(&mut self, receipt: &RequestMemberSetReceipt, _: &Wants) -> bool {
        receipt.walk_key().is_some()
    }
    fn admit_request(&mut self, _: &AdmittedRequest) -> bool {
        self.admitted = true;
        true
    }
    async fn choose(&mut self, _: &Wants) -> RoutedHold {
        if !self.chooses {
            return RoutedHold::Unrouted;
        }
        self.chose_unadmitted = Some(!self.admitted);
        self.queue.front().map_or(RoutedHold::Unrouted, |member| {
            RoutedHold::Member(Arc::from(&*member.qualified_member))
        })
    }
    async fn next(&mut self, _: &Wants) -> Option<Candidate> {
        self.queue.pop_front()
    }
    fn declined(&mut self, _: &Candidate) {}
    fn failed(&mut self, _: &Candidate, _: &Failure) {
        self.failed += 1;
    }
    fn served(&mut self, _: &Candidate) {}
}

/// The far end: its first `failing` sends fail before any reply, every later one answers 200.
struct Far {
    failing: usize,
    opened: usize,
}

impl Far {
    fn answering() -> Self {
        Self {
            failing: 0,
            opened: 0,
        }
    }

    fn failing(failing: usize) -> Self {
        Self { failing, opened: 0 }
    }
}

impl UpSend for Far {
    type Rest<'a> = Whole;

    async fn open<'a>(
        &'a mut self,
        _: &'a Candidate,
        _: UpExchange,
    ) -> Result<UpOpen<Whole>, SendFailed> {
        self.opened += 1;
        if self.opened <= self.failing {
            return Err(SendFailed);
        }
        Ok(UpReply {
            status: 200,
            headers: Vec::new(),
            body: b"ok".to_vec(),
        }
        .opened())
    }
}

/// The instance's intents: it holds the instance's refused-FORWARD count and window (MC3), as `KernelIntents` does.
struct Store<'a>(&'a crate::plane_driver::port_session::WalkRefusals);

impl IntentHost for Store<'_> {
    fn walk_refusals(&self) -> Option<&crate::plane_driver::port_session::WalkRefusals> {
        Some(self.0)
    }

    fn lookup<'a>(
        &'a self,
        _: Scope,
        _: u32,
        _: u32,
        key: &'a [u8],
        looked: &'a mut Looked,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        looked.push(&[key], b"v");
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
    fn work<'a>(&'a self, _: &'a WorkIntent<'a>) -> BoxFut<'a, WorkOutcome<'a>> {
        Box::pin(std::future::ready(WorkOutcome::unsupported()))
    }
    fn push<'a>(&'a self, _: u64, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn signal(&self, _: &[u8], _: Option<[u8; 32]>) {}
}

// ---------------------------------------------------------------------------------------------
// The money: the seat's catalog, the group's budget of the sum, the real plane money.
// ---------------------------------------------------------------------------------------------

struct NoChildren;
impl NestRoute for NoChildren {
    fn nest(&self, _: InvocationContext, _: Nest, _: NestDone) {
        panic!("no child in these sessions");
    }
}

struct Posted;
impl EndPost for Posted {
    fn post(&self, _: &UnitCtx, _: Ended) {}
}

/// The seat's catalog, written in the existing fixture grammar (`crate::tests::pools_grammar`):
/// one member `m`; the key is granted every item of the seat's scope kind.
fn routes() -> RequestRoutes {
    // The seat is the models plane under its own instance: it declares the scope kind `pool` the
    // key is granted under.
    crate::tests::bind_llm_plane_as(INSTANCE);
    use crate::config::{self, providers};
    let grammar = crate::tests::pools_grammar(INSTANCE);
    let definitions = providers::catalog_from_str(
        "provider:\n  protocol: wire\n  base_url: https://upstream.example\n",
        &grammar,
    )
    .unwrap();
    let deployment = config::deploy_from_yaml_str(
        "providers:\n  provider: {api_key: none}\npools:\n  models:\n    m:\n      provider: provider\n      upstream_model: wire-m\n  p: {members: [m]}\n",
        &grammar,
    )
    .unwrap();
    let mut resolved = config::resolve_with_provider_planes(
        &deployment,
        &definitions,
        // The models plane owns `upstream_model` on its members (its settings schema states it); a
        // plane stating no settings schema owns no member key, so the reader would refuse it.
        &[crate::tests::pools_plane(INSTANCE, &["wire"])],
    )
    .unwrap();
    RequestRoutes::new(
        INSTANCE,
        Some(Arc::from("pool")),
        Some(Arc::new(resolved.catalogs.remove(INSTANCE).unwrap())),
        None,
    )
    .unwrap()
}

/// Group `g` with a hard monthly budget of `cap` of the sum, through the limit grammar.
fn budget(cap: u64) -> Arc<CostBasis> {
    let limit = format!("{{ budget: {cap}, of: {SUM}, per: month }}");
    let groups = BTreeMap::from([(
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
    routes: Arc<RequestRoutes>,
    plane: Plane,
    /// This instance's refused-FORWARD count and report window (MC3), lent to its intents.
    refusals: crate::plane_driver::port_session::WalkRefusals,
}

async fn rig(id: &str, cap: u64) -> Rig {
    install_fixture();
    let gov = Arc::new(
        GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .expect("gov"),
    );
    let money = Arc::new(PlaneMoney::new(Arc::clone(&gov), Arc::new(Posted)));
    let key = Arc::new(VirtualKey {
        id: id.into(),
        generation_hash: format!("h:{id}"),
        name: id.into(),
        enabled: true,
        group: Some("g".into()),
        allowed_scopes: Some(vec![ScopeRef::of(
            "pool",
            crate::plane_grants::grant::ALL_ITEMS,
        )]),
        revision: 1,
        ..Default::default()
    });
    Rig {
        plane: Plane {
            gov: Arc::clone(&gov),
            upstreams: Mutex::new(Vec::new()),
            monies: Mutex::new(Vec::new()),
            expected: Mutex::new(None),
        },
        refusals: crate::plane_driver::port_session::WalkRefusals::new(),
        gov,
        money,
        cost: budget(cap),
        key,
        routes: Arc::new(routes()),
    }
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

/// One request as its session finds it on the native path: registered under the rig's key, its
/// walk over `members`, its money the rig's. A money refusal is noted in `refused`.
struct Request {
    pending: Pending,
    walk: Walk,
    refused: Arc<Mutex<Option<String>>>,
    _lease: NativeInvocationAdmission,
}

fn request(rig: &Rig, unit: u64, members: &[&str]) -> Request {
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
    let context = InvocationContext::new(
        Arc::new(ServingGeneration::new(core, Arc::new(NoChildren))),
        caller,
        unit,
    )
    .unwrap();
    let walk = Walk {
        queue: members.iter().map(|member| candidate(member)).collect(),
        request: Some(RequestWalk::new(&context).unwrap()),
        failed: 0,
        chooses: false,
        chose_unadmitted: None,
        admitted: false,
    };
    let allocation = RequestAllocation::new(context, Arc::clone(&rig.cost), NOW).unwrap();
    let refused = Arc::new(Mutex::new(None));
    let noted = Arc::clone(&refused);
    let money = Arc::clone(&rig.money);
    let unavailable = || ClientRefusal {
        status: 503,
        code: busbar_plugin_sdk::fail::refused::R_POLICY,
        text: "unavailable".into(),
    };
    // The listener's ordinary commit (`port_mount`): the real admission, its rollback, its unit.
    let pending = Pending::new(allocation, Arc::clone(&rig.routes), None, move |receipt| {
        let committing = receipt.begin().map_err(|_| unavailable())?;
        let request = money
            .admit_existing(committing, classes(), FeeRefund::CallerStatus)
            .map_err(|error| {
                *noted.lock().unwrap() = Some(format!("{error:?}"));
                ClientRefusal {
                    status: 429,
                    code: busbar_plugin_sdk::fail::refused::R_BUDGET,
                    text: "budget exhausted".into(),
                }
            })?;
        let rollback = money
            .admission_rollback(&request)
            .map_err(|_| unavailable())?;
        let unit = Unit {
            ctx: UnitCtx {
                call: busbar_contract::caps::CallId::UNBOUND,
                key: request.unit(),
                origin: busbar_contract::caps::OriginKind::Client,
                session: None,
                generation: Generation::FIRST,
                admin_listener: false,
                kernel_verb_only: false,
            },
            money: PortMoney::new(money.clone(), classes(), Arc::new(CoreAudit)),
            journal: None,
        };
        AdmittedUnit::ordinary(request, unit, rollback).map_err(|_| unavailable())
    });
    Request {
        pending,
        walk,
        refused,
        _lease: lease,
    }
}

/// The session's effects on the native path: the pending admission and its invocation.
struct Admitting<'a>(&'a Pending);
impl Effects for Admitting<'_> {
    fn admission(&self) -> Option<&Pending> {
        Some(self.0)
    }
    fn invocation(&self) -> Option<&InvocationContext> {
        Some(self.0.context())
    }
    fn emit(&self, _: u64, _: &[u8]) {}
}

/// One whole session of `request` stating `body` (`<actual>`), over `far`.
async fn serve(
    rig: &Rig,
    request: &mut Request,
    body: &[u8],
    far: &mut Far,
) -> Result<Ran, SessionError> {
    let store = Store(&rig.refusals);
    let resolver = Resolver::new(&store, Some([1; 32]));
    let refusals = CoreRefusals::new();
    let effects = Admitting(&request.pending);
    Box::pin(super::run_session(
        &rig.plane,
        &req(),
        body,
        Drive {
            resolver: &resolver,
            members: Some(&mut request.walk),
            send: Some(far),
            protocol: "wire",
            refusals: &refusals,
            effects: &effects,
            books: &request.pending,
            carrier: None,
        },
    ))
    .await
}

/// The unit's settlement as the listener makes it (`port_mount::Settle`): `status`, `ran`.
fn settle(rig: &Rig, request: &Request, status: u32, ran: bool) {
    let unit = request
        .pending
        .admitted()
        .expect("the request was admitted")
        .request
        .unit();
    rig.money.settle_end_as(unit, end_of(status, ran));
}

fn admitted(request: &Request) -> bool {
    request.pending.admitted().is_some()
}

// ---------------------------------------------------------------------------------------------
// The tests.
// ---------------------------------------------------------------------------------------------

/// Two units in flight, each estimating 40 widgets, against a budget of 50: the first holds 40
/// before its upstream is asked; the second's admission finds 0 settled + 40 reserved + 40 > 50
/// and is refused as the dry budget, before its `upstream` is ever called and with nothing held.
/// Settling the first posts its 30 and gives its 40 back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_unit_whose_estimate_does_not_fit_is_refused_before_its_upstream() {
    let rig = rig("vk_s8_second", 50).await;
    rig.plane.expecting(Some(40));
    let mut first = request(&rig, 801, &["m1"]);
    Box::pin(serve(&rig, &mut first, b"30", &mut Far::answering()))
        .await
        .expect("the first unit runs");
    assert!(admitted(&first));
    assert_eq!(
        rig.plane.upstreams(),
        [(n(0), n(40))],
        "the first unit held its estimate before its upstream was asked"
    );
    assert_eq!(used(&rig.gov), (n(0), n(40)), "in flight until it settles");

    let mut second = request(&rig, 802, &["m1"]);
    let refused = Box::pin(serve(&rig, &mut second, b"30", &mut Far::answering())).await;
    assert!(
        matches!(refused, Err(SessionError::AdmissionRefused(_))),
        "{refused:?}"
    );
    assert!(!admitted(&second));
    let why = second
        .refused
        .lock()
        .unwrap()
        .clone()
        .expect("the money said why");
    assert!(why.contains("Blocked") && why.contains(SUM), "{why}");
    assert_eq!(
        rig.plane.upstreams().len(),
        1,
        "the second unit's upstream was never called"
    );
    assert_eq!(used(&rig.gov), (n(0), n(40)), "the refusal holds nothing");

    settle(&rig, &first, 200, true);
    assert_eq!(
        used(&rig.gov),
        (n(30), n(0)),
        "the settle posted the actual, then gave the hold back"
    );
    assert_eq!(rig.gov.unit_windows.live_cells(), 0);
}

/// A unit whose upstream fails (its only member's send fails before any reply) used nothing: its
/// settle posts nothing and gives its whole hold back, so the whole cap is free again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_failed_upstream_gives_back_its_whole_hold() {
    let rig = rig("vk_s8_failed", 50).await;
    rig.plane.expecting(Some(40));
    let mut failed = request(&rig, 811, &["m1"]);
    let _ = Box::pin(serve(
        &rig,
        &mut failed,
        b"30",
        &mut Far::failing(usize::MAX),
    ))
    .await;
    assert!(admitted(&failed));
    assert_eq!(failed.walk.failed, 1, "its one member failed");
    assert_eq!(rig.plane.upstreams(), [(n(0), n(40))]);
    assert_eq!(used(&rig.gov), (n(0), n(40)), "held until the unit settles");

    // As the listener settles a session that failed: a gateway failure that ran nothing.
    settle(&rig, &failed, 502, false);
    assert_eq!(
        used(&rig.gov),
        (n(0), n(0)),
        "nothing posted, the whole hold given back"
    );
    assert_eq!(rig.gov.unit_windows.live_cells(), 0);

    rig.plane.expecting(Some(50));
    let mut whole = request(&rig, 812, &["m1"]);
    Box::pin(serve(&rig, &mut whole, b"0", &mut Far::answering()))
        .await
        .expect("the whole cap is free again");
    assert!(admitted(&whole));
    settle(&rig, &whole, 200, true);
    assert_eq!(used(&rig.gov), (n(0), n(0)));
}

/// A unit that uses less than it estimated frees the difference at its settle: 40 estimated, 10
/// used, so a next unit estimating 40 fits (10 + 40 = 50), which it would not with the first
/// unit's 40 still held, and one more estimating 1 does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_actual_below_the_estimate_frees_the_difference_at_settle() {
    let rig = rig("vk_s8_below", 50).await;
    rig.plane.expecting(Some(40));
    let mut first = request(&rig, 821, &["m1"]);
    Box::pin(serve(&rig, &mut first, b"10", &mut Far::answering()))
        .await
        .expect("the first unit runs");
    assert_eq!(used(&rig.gov), (n(0), n(40)));
    settle(&rig, &first, 200, true);
    assert_eq!(used(&rig.gov), (n(10), n(0)), "10 settled, 30 freed");

    let mut next = request(&rig, 822, &["m1"]);
    Box::pin(serve(&rig, &mut next, b"40", &mut Far::answering()))
        .await
        .expect("10 settled + 40 fits 50");
    assert!(admitted(&next));
    assert_eq!(used(&rig.gov), (n(10), n(40)));

    rig.plane.expecting(Some(1));
    let mut over = request(&rig, 823, &["m1"]);
    let refused = Box::pin(serve(&rig, &mut over, b"1", &mut Far::answering())).await;
    assert!(
        matches!(refused, Err(SessionError::AdmissionRefused(_))),
        "{refused:?}"
    );
    settle(&rig, &next, 200, true);
    assert_eq!(used(&rig.gov), (n(50), n(0)));
}

/// A unit's walk retries: its first member's send fails and its second serves. The unit was
/// admitted once and holds its estimate once: both attempts' `upstream` found exactly 40 held,
/// and its settle posts the actual once and gives the one hold back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_retried_unit_holds_its_estimate_once() {
    let rig = rig("vk_s8_retry", 50).await;
    rig.plane.expecting(Some(40));
    let mut retried = request(&rig, 831, &["m1", "m2"]);
    Box::pin(serve(&rig, &mut retried, b"35", &mut Far::failing(1)))
        .await
        .expect("the second member serves");
    assert_eq!(retried.walk.failed, 1, "the first member failed");
    assert_eq!(
        rig.plane.upstreams(),
        [(n(0), n(40)), (n(0), n(40))],
        "each attempt found the one hold, never a second"
    );
    assert_eq!(used(&rig.gov), (n(0), n(40)));
    settle(&rig, &retried, 200, true);
    assert_eq!(used(&rig.gov), (n(35), n(0)));
    settle(&rig, &retried, 200, true);
    assert_eq!(
        used(&rig.gov),
        (n(35), n(0)),
        "a second settlement posts nothing again"
    );
    assert_eq!(rig.gov.unit_windows.live_cells(), 0);
}

/// The race on the driver path: six threads each serve twelve whole sessions at once, every
/// actual at most its estimate, each admitted unit settled (twice: the second finds nothing),
/// while two checkers read the window under its shard guard all the while. Settled + reserved
/// never passes the cap, and at the end the ledger holds exactly the actuals of the admitted units
/// (nothing charged twice), no hold is left and no unit is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn racing_units_on_the_driver_path_never_pass_the_cap_nor_charge_twice() {
    const CAP: u64 = 120;
    const THREADS: u64 = 6;
    const UNITS: u64 = 12;
    const CHECKERS: usize = 2;
    // The operator's one expectation of a unit: every actual stays within it.
    const ESTIMATE: u64 = 20;
    let rig = rig("vk_s8_race", CAP).await;
    rig.plane.expecting(Some(ESTIMATE));
    let posted = AtomicU64::new(0);
    let over = AtomicU64::new(0);
    let served = AtomicU64::new(0);
    let left = AtomicUsize::new(THREADS as usize);

    tokio::task::block_in_place(|| {
        std::thread::scope(|s| {
            for _ in 0..CHECKERS {
                let (rig, over, left) = (&rig, &over, &left);
                s.spawn(move || {
                    while left.load(Ordering::SeqCst) > 0 {
                        let (settled, reserved) = used(&rig.gov);
                        if settled.checked_add(reserved).expect("in range") > n(CAP) {
                            over.fetch_add(1, Ordering::SeqCst);
                        }
                        std::thread::yield_now();
                    }
                });
            }
            for t in 0..THREADS {
                let (rig, posted, served, left) = (&rig, &posted, &served, &left);
                s.spawn(move || {
                    // A worker that ends on any path, a panic included, stops the checkers.
                    struct Done<'a>(&'a AtomicUsize);
                    impl Drop for Done<'_> {
                        fn drop(&mut self) {
                            self.0.fetch_sub(1, Ordering::SeqCst);
                        }
                    }
                    let _done = Done(left);
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("a worker runtime");
                    for k in 0..UNITS {
                        let seed = t * 31 + k * 7;
                        let actual = (seed * 13) % (ESTIMATE + 1);
                        let body = format!("{actual}");
                        // The whole unit on the worker's runtime: registered, served, settled.
                        runtime.block_on(async {
                            let mut unit = request(rig, 10_000 + t * 100 + k, &["m1"]);
                            let _ = Box::pin(serve(
                                rig,
                                &mut unit,
                                body.as_bytes(),
                                &mut Far::answering(),
                            ))
                            .await;
                            if admitted(&unit) {
                                settle(rig, &unit, 200, true);
                                settle(rig, &unit, 200, true);
                                posted.fetch_add(actual, Ordering::SeqCst);
                                served.fetch_add(1, Ordering::SeqCst);
                            }
                        });
                        std::thread::yield_now();
                    }
                });
            }
        });
    });

    assert!(served.load(Ordering::SeqCst) > 0, "some units were served");
    assert_eq!(
        over.load(Ordering::SeqCst),
        0,
        "settled + reserved passed the cap while every actual was within its estimate"
    );
    assert_eq!(
        used(&rig.gov),
        (n(posted.load(Ordering::SeqCst)), n(0)),
        "the ledger holds exactly the actuals posted, once each, and no hold is left"
    );
    assert_eq!(rig.gov.unit_windows.live_cells(), 0);
    assert_eq!(rig.money.open_units(), 0, "every admitted unit settled");
}

// ---------------------------------------------------------------------------------------------
// The estimate as a count: rounded up, never down; nothing stated is no estimate.
// ---------------------------------------------------------------------------------------------

#[test]
fn an_operators_expectation_becomes_a_count_rounded_up_to_the_count_scale() {
    let estimated = |expected: f64| {
        let classes: Arc<[UsageClass]> = Arc::from(vec![UsageClass {
            class: "widgets".into(),
            expected_units: Some(expected),
        }]);
        UnitEstimates::of(&classes)
            .each()
            .map(|(_, count)| count)
            .next()
    };
    assert_eq!(estimated(40.0), Some(n(40)));
    assert_eq!(estimated(1.5), Some(Count::from_micros(1_500_000)));
    assert_eq!(
        estimated(0.000_000_1),
        Some(Count::from_micros(1)),
        "a quantity finer than the scale rounds up to one micro-unit, never down to nothing"
    );
    assert_eq!(estimated(0.0), Some(Count::ZERO));
    assert_eq!(estimated(f64::NAN), None, "a non-count states no estimate");
}

#[test]
fn a_declared_default_becomes_a_count_rounded_up_and_a_non_count_is_none() {
    assert_eq!(estimate_of_default(4.0), Some(n(4)));
    assert_eq!(estimate_of_default(0.0000001), Some(Count::from_micros(1)));
    assert_eq!(
        estimate_of_default(2.5),
        Some(Count::from_micros(2_500_000))
    );
    assert_eq!(estimate_of_default(0.0), Some(Count::ZERO));
    for none in [f64::NAN, f64::INFINITY, f64::NEG_INFINITY, -1.0, -0.000001] {
        assert_eq!(estimate_of_default(none), None, "{none} is no estimate");
    }
    assert_eq!(
        estimate_of_default(1e300),
        Some(Count::MAX),
        "past the range: the range's end, which no cap admits"
    );
}

#[test]
fn the_operators_expectation_is_the_estimate_and_a_class_without_one_has_none() {
    let declared: Arc<[UsageClass]> = Arc::from(vec![
        UsageClass {
            class: "widgets".into(),
            expected_units: Some(99.0),
        },
        UsageClass {
            class: "gadgets".into(),
            expected_units: Some(4.0),
        },
        UsageClass {
            class: "sprockets".into(),
            expected_units: None,
        },
        UsageClass {
            class: "cogs".into(),
            expected_units: Some(f64::NAN),
        },
    ]);
    let estimates = UnitEstimates::of(&declared);
    let each: Vec<(&str, Count)> = estimates.each().collect();
    assert_eq!(
        each,
        [("widgets", n(99)), ("gadgets", n(4))],
        "the operator's expectation of each; no expectation and NaN: none"
    );
    let none = UnitEstimates::of(&Arc::from(vec![UsageClass {
        class: "widgets".into(),
        expected_units: None,
    }]));
    assert!(none.is_empty(), "settle-only: nothing is reserved");
}

// ---------------------------------------------------------------------------------------------
// INTERFACE-MOVE row 25 (MEDIA-ANSWER-FIRST): an answer-first unit is admitted, with its money, on
// the walk its plane stated beside its accept, once. What its plane says after that admission.
// ---------------------------------------------------------------------------------------------

/// The log lines one session wrote, as text.
#[derive(Clone, Default)]
struct Lines(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Lines {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// One answer-first session of `body` (after [`ANSWER_FIRST`]) on unit `unit`, with what it logged.
async fn answer_first(
    rig: &Rig,
    unit: u64,
    then: &'static [u8],
) -> (Result<Ran, SessionError>, Request, String) {
    let lines = Lines::default();
    let writer = lines.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_target(false)
        .with_ansi(false)
        .with_max_level(tracing::Level::DEBUG)
        .finish();
    let mut request = request(rig, unit, &["m"]);
    let body = [ANSWER_FIRST, then].concat();
    let ran = {
        let _logged = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        Box::pin(serve(rig, &mut request, &body, &mut Far::answering())).await
    };
    let logged = String::from_utf8(lines.0.lock().unwrap().clone()).unwrap();
    (ran, request, logged)
}

/// M1: the accept's walk is stated before the unit's one admission and read there. An accept that states its wants
/// again after the unit was admitted on them (here: restating the same member) is a plane fault, never a second
/// admission and never silently dropped: nothing is walked and no far end is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_accept_stating_its_walk_after_the_admission_is_a_plane_fault() {
    let rig = rig("vk_row25_restate", 1_000_000).await;
    let (ran, request, _) = answer_first(&rig, 851, b"restate").await;
    assert!(
        admitted(&request),
        "the unit was admitted on the accept's walk"
    );
    assert!(
        matches!(
            ran,
            Err(SessionError::Violation(
                crate::plane_driver::port_session::Violation::AcceptWalk
            ))
        ),
        "{ran:?}"
    );
    assert!(rig.plane.upstreams().is_empty(), "nothing was walked");
}

/// M3: the deferred FORWARD of an answer-first unit restates the walk its accept was admitted on. One naming another
/// walk (`p`, the pool) is refused, never walked, and the refusal is logged with its audit word, the route and both
/// walks (operator names only); one restating `m` is walked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deferred_forward_naming_another_walk_than_the_admitted_accept_is_refused_and_logged() {
    let rig = rig("vk_row25_forward", 1_000_000).await;
    let (ran, request, logged) = answer_first(&rig, 852, b"forward p").await;
    assert!(
        admitted(&request),
        "the unit was admitted on the accept's walk"
    );
    assert!(matches!(ran, Err(SessionError::NotDriven)), "{ran:?}");
    assert!(
        rig.plane.upstreams().is_empty(),
        "the other walk was never walked"
    );
    assert!(
        logged.contains("forward_walk_refused"),
        "the refusal is logged: {logged}"
    );
    let refusal = logged
        .lines()
        .find(|line| line.contains("forward_walk_refused"))
        .unwrap_or_default();
    assert!(
        refusal.contains("WARN")
            && refusal.contains("route=1")
            && refusal.contains("stated=Some(\"p\")"),
        "{refusal}"
    );

    let (ran, request, logged) = answer_first(&rig, 853, b"forward m").await;
    assert!(admitted(&request));
    assert!(!logged.contains("forward_walk_refused"), "{logged}");
    assert_eq!(
        rig.plane.upstreams().len(),
        1,
        "the restated walk is walked: {ran:?}"
    );
}

/// MC2: the deferred FORWARD of an answer-first unit restates the SAME walk its accept was admitted on, every want
/// equal. One naming the admitted member `m` but stating a want the accept did not (here W_STREAM 1) is another
/// walk: refused and logged, never walked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deferred_forward_stating_a_want_the_accept_did_not_is_refused() {
    let rig = rig("vk_row25_forward_stream", 1_000_000).await;
    let (ran, request, logged) = answer_first(&rig, 854, b"forward m stream").await;
    assert!(
        admitted(&request),
        "the unit was admitted on the accept's walk"
    );
    assert!(matches!(ran, Err(SessionError::NotDriven)), "{ran:?}");
    assert!(
        rig.plane.upstreams().is_empty(),
        "the other walk was never walked"
    );
    assert!(
        logged.contains("forward_walk_refused"),
        "the refusal is logged: {logged}"
    );
}

/// MC3: a refused FORWARD walk is counted per plane instance and logged once per instance per window, never once per
/// session: two sessions of one instance both name another walk; both are counted, only the first is logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_forward_walk_is_counted_per_instance_and_logged_once_a_window() {
    let rig = rig("vk_row25_refusals", 1_000_000).await;
    let (_, _, first) = answer_first(&rig, 855, b"forward p").await;
    let (_, _, second) = answer_first(&rig, 856, b"forward p").await;
    assert_eq!(
        rig.refusals.count(),
        2,
        "both refusals are counted on the instance"
    );
    let lines = |logged: &str| logged.matches("forward_walk_refused").count();
    assert_eq!(lines(&first), 1, "the window's first is logged: {first}");
    assert_eq!(lines(&second), 0, "the rest are held: {second}");
}

/// MC3: the refusal line prints no plane-written member text unbounded: a FORWARD naming a 300-byte member is
/// refused, and the line that says so holds none of that text whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_forward_walk_line_bounds_the_planes_member_text() {
    let rig = rig("vk_row25_long", 1_000_000).await;
    let (ran, _, logged) = answer_first(&rig, 857, b"forward long").await;
    assert!(matches!(ran, Err(SessionError::NotDriven)), "{ran:?}");
    assert!(
        logged.contains("forward_walk_refused"),
        "the refusal is logged: {logged}"
    );
    assert!(
        !logged.contains(&"x".repeat(100)),
        "the plane's member text is bounded in the line: {logged}"
    );
}

/// The counters recorded, by metric name (the refused-walk family carries no labels).
#[derive(Default)]
struct Counted(Mutex<BTreeMap<String, Arc<AtomicU64>>>);

impl Counted {
    fn get(&self, name: &str) -> u64 {
        self.0
            .lock()
            .unwrap()
            .get(name)
            .map_or(0, |n| n.load(Ordering::Relaxed))
    }
}

impl metrics::Recorder for Counted {
    fn describe_counter(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_gauge(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn describe_histogram(
        &self,
        _: metrics::KeyName,
        _: Option<metrics::Unit>,
        _: metrics::SharedString,
    ) {
    }
    fn register_counter(&self, key: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Counter {
        let cell = Arc::clone(
            self.0
                .lock()
                .unwrap()
                .entry(key.name().to_owned())
                .or_default(),
        );
        metrics::Counter::from_arc(cell)
    }
    fn register_gauge(&self, _: &metrics::Key, _: &metrics::Metadata<'_>) -> metrics::Gauge {
        metrics::Gauge::noop()
    }
    fn register_histogram(
        &self,
        _: &metrics::Key,
        _: &metrics::Metadata<'_>,
    ) -> metrics::Histogram {
        metrics::Histogram::noop()
    }
}

/// MCb: a refused FORWARD walk is counted where an operator reads it, not only in the window's line: N refused
/// walks are N in `busbar_plane_forward_walk_refused_total` (no labels), the held ones included; a FORWARD that
/// restates its walk counts nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn n_refused_forward_walks_count_n_in_the_refused_walk_counter() {
    const FAMILY: &str = "busbar_plane_forward_walk_refused_total";
    const N: u64 = 3;
    assert_eq!(crate::snapshot::PLANE_FORWARD_WALK_REFUSED_TOTAL, FAMILY);
    let counted = Counted::default();
    let _recording = metrics::set_default_local_recorder(&counted);
    let rig = rig("vk_mcb_refused_counter", 1_000_000).await;
    for unit in 0..N {
        let (ran, _, _) = answer_first(&rig, 860 + unit, b"forward p").await;
        assert!(matches!(ran, Err(SessionError::NotDriven)), "{ran:?}");
    }
    assert_eq!(
        rig.refusals.count(),
        N,
        "each refusal is counted on the instance"
    );
    assert_eq!(
        counted.get(FAMILY),
        N,
        "N refused walks are N in the counter, the held ones included"
    );
    let (_, request, _) = answer_first(&rig, 870, b"forward m").await;
    assert!(admitted(&request));
    assert_eq!(counted.get(FAMILY), N, "a restated walk counts nothing");
}

// ---------------------------------------------------------------------------------------------
// The money hold: a spend budget holds the operator's estimate at the price of the member chosen
// before admission, and follows the walk to each fallback member.
// ---------------------------------------------------------------------------------------------

/// Group `g` with a monthly spend budget of `cap` minor units, over the flat card: one widget costs
/// one minor unit on member `m` and three on member `p`.
fn priced(cap: u64) -> Arc<CostBasis> {
    let limit = format!("{{ budget: {cap}, per: month }}");
    let groups = BTreeMap::from([(
        "g".to_string(),
        GroupCfg {
            enabled: true,
            limits: vec![busbar_contract::yaml::from_str::<LimitCfg>(&limit).expect("parses")],
            ..Default::default()
        },
    )]);
    let card: BTreeMap<String, crate::config::RateEntryCfg> = BTreeMap::from([
        (
            "m".to_string(),
            crate::config::RateEntryCfg::of([("widgets", 10_000_000)]),
        ),
        (
            "p".to_string(),
            crate::config::RateEntryCfg::of([("widgets", 30_000_000)]),
        ),
    ]);
    Arc::new(CostBasis::resolve_parts(Some(&card), 0, &groups))
}

async fn priced_rig(id: &str, cap: u64) -> Rig {
    let mut rig = rig(id, 0).await;
    rig.cost = priced(cap);
    rig
}

/// The money held on group `g`'s monthly spend budget, in minor units.
fn held_money(gov: &GovState) -> i64 {
    gov.money_reserved_minor(
        &crate::cost::group_bucket_id("g", "month", None),
        budget_window("month", NOW),
    )
}

/// The member is chosen BEFORE the money is asked, and the admission holds at that member's price:
/// the walk's head `p` (3 a widget), not its cheaper `m`. Settling gives the hold back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admission_holds_at_the_member_chosen_before_it() {
    let rig = priced_rig("vk_hold_chosen", 100).await;
    rig.plane.expecting(Some(5));
    let mut unit = request(&rig, 901, &["p", "m"]);
    unit.walk.chooses = true;
    Box::pin(serve(&rig, &mut unit, b"5", &mut Far::answering()))
        .await
        .expect("the chosen member serves");
    assert_eq!(
        unit.walk.chose_unadmitted,
        Some(true),
        "the member was chosen before the admission"
    );
    assert_eq!(
        *rig.plane.monies.lock().unwrap(),
        [15],
        "5 widgets held at the chosen member's price before its upstream was asked"
    );
    settle(&rig, &unit, 200, true);
    assert_eq!(held_money(&rig.gov), 0, "the settle gives the hold back");
}

/// On fallback the hold follows the member: `m` fails before any reply and `p` serves; `m`'s
/// attempt found 5 held, `p`'s found 15.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fallback_reholds_at_the_next_members_price() {
    let rig = priced_rig("vk_hold_fallback_driver", 100).await;
    rig.plane.expecting(Some(5));
    let mut unit = request(&rig, 902, &["m", "p"]);
    unit.walk.chooses = true;
    Box::pin(serve(&rig, &mut unit, b"5", &mut Far::failing(1)))
        .await
        .expect("the second member serves");
    assert_eq!(unit.walk.failed, 1);
    assert_eq!(
        *rig.plane.monies.lock().unwrap(),
        [5, 15],
        "re-held at the fallback member's price before it was asked"
    );
    settle(&rig, &unit, 200, true);
    assert_eq!(held_money(&rig.gov), 0);
}

/// A fallback whose hold does not fit the budget is refused under the budget's rule: the walk ends
/// with the budget's refusal code and the dearer member is never asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_fallback_whose_hold_does_not_fit_is_refused_with_the_budget_code() {
    let rig = priced_rig("vk_hold_fallback_refused", 10).await;
    rig.plane.expecting(Some(5));
    let mut unit = request(&rig, 903, &["m", "p"]);
    unit.walk.chooses = true;
    let ran = Box::pin(serve(&rig, &mut unit, b"5", &mut Far::failing(1)))
        .await
        .expect("the walk ends answered");
    assert_eq!(
        *rig.plane.monies.lock().unwrap(),
        [5],
        "the dearer fallback was never asked"
    );
    assert_eq!(
        ran.walk_refusal,
        Some(busbar_plugin_sdk::fail::refused::R_BUDGET),
        "refused with the budget's code"
    );
    settle(&rig, &unit, 502, false);
    assert_eq!(held_money(&rig.gov), 0);
}

/// An admission whose hold at the chosen member's price does not fit is refused before any upstream
/// is asked, and holds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_admission_whose_hold_does_not_fit_is_refused_before_its_upstream() {
    let rig = priced_rig("vk_hold_admission_refused", 10).await;
    rig.plane.expecting(Some(5));
    let mut unit = request(&rig, 904, &["p"]);
    unit.walk.chooses = true;
    let refused = Box::pin(serve(&rig, &mut unit, b"5", &mut Far::answering())).await;
    assert!(
        matches!(refused, Err(SessionError::AdmissionRefused(_))),
        "{refused:?}"
    );
    assert!(!admitted(&unit));
    assert!(rig.plane.monies.lock().unwrap().is_empty());
    assert_eq!(held_money(&rig.gov), 0);
}
