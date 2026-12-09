// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use crate::auth::native_chain::{AuthInstance, AuthOwners, OpenedAuth};
use crate::auth::verdicts::{VerdictPolicy, Verdicts};
use crate::config::groups::GroupCfg;
use crate::guest::{Claimant, GuestList, Line, LineAuth, Route};
use crate::host_services::{KernelServices, NativeInvocationAdmission, Nest, NestDone, NestRoute};
use crate::inbound::native::tests::{accepted, app, Transport};
use crate::inbound::native::{
    CompletingPhysicalRequest, PhysicalConnection, PhysicalListener, PhysicalPlan, StreamOwner,
};
use crate::issued::IssuedCredentials;
use crate::limits::process_admission::{AdmissionClass, ProcessAdmission};
use crate::plane_driver::port_intents::Namespace;
use crate::plane_driver::port_routes::Mounted;
use crate::plane_driver::port_session::SessionError;
use crate::plane_driver::{EndPost, FeeRefund, PlaneMoney};
use crate::plane_grants::{KeyRefresh, ReplayGuard};
use crate::plugin_records::RecordsDenied;
use crate::resource_admission::{ForwardFact, FrozenRequest, ResourceFact};
use crate::router::PreparedListener;
use crate::state::AppHandle;
use busbar_contract::kinds::codes::KindCode;
use busbar_contract::records::ScopeRef;
use busbar_contract::route::{METHOD_POST, PATH_EXACT};
use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::host_side::caller::Caller as AbiCaller;
use busbar_plugin_sdk::host_side::caller::{BoxFut, InstanceLimits};
use busbar_plugin_sdk::records::{tag, Records, Reply, U64Rec, Writer};
use busbar_ports::auth::{
    decode_verify_ok, AuthIn, AuthPort, LoginAnswer, LoginIn, OutboundAnswer, ServeIn, ServeOut,
    UpstreamIn, Verify, VerifyAnswer, VerifyOk,
};
use busbar_ports::plane::route_who;
use busbar_ports::PortError;
use std::collections::BTreeMap;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

// Preserve the existing physical fixtures while using the production one-shot preparation.
trait PreparePhysicalFixture {
    async fn prepare_test(
        &self,
        physical: crate::inbound::native::CompletingPhysicalRequest,
        selection: Vec<u8>,
        cx: CallCx,
    ) -> Result<PreparedPhysicalFixture, DataRefused>;
}
struct PreparedPhysicalFixture {
    physical: crate::inbound::native::CompletingPhysicalRequest,
    pending: PendingData,
}
impl PreparedPhysicalFixture {
    async fn complete(self) -> Result<AuthorizedPhysicalData, DataRefused> {
        let authorization = self
            .pending
            .complete()
            .await
            .map_err(|error| error.reason())?;
        self.physical
            .complete(authorization)
            .map_err(|_| DataRefused::Cancelled)
    }
}
impl PreparePhysicalFixture for Arc<NativeDataRoute> {
    async fn prepare_test(
        &self,
        mut physical: crate::inbound::native::CompletingPhysicalRequest,
        selection: Vec<u8>,
        cx: CallCx,
    ) -> Result<PreparedPhysicalFixture, DataRefused> {
        let preparation = physical
            .begin_data_preparation()
            .map_err(|_| DataRefused::Cancelled)?;
        let pending = self
            .prepare(preparation, cx)
            .await
            .map_err(|error| error.reason())?;
        let pending = if self.selects() {
            pending
                .select(|_, _| Ok(Ok(selection)))
                .map_err(|error| error.reason())?
        } else {
            pending
        };
        Ok(PreparedPhysicalFixture { physical, pending })
    }
}

struct Owners(AtomicUsize, AtomicBool);
impl IssuedCredentials for Owners {
    fn lookup<'a>(&'a self, _: u64, _: &'a str, _: &'a str) -> BoxFut<'a, SecureVec> {
        panic!("an identity answer must not perform issued lookup");
    }
}
impl ReplayGuard for Owners {
    fn claim_until<'a>(
        &'a self,
        _: &'a AbiCaller<'_>,
        _: &'a [u8],
        _: u64,
    ) -> BoxFut<'a, Result<bool, RecordsDenied>> {
        let first = self.0.fetch_add(1, Ordering::SeqCst) == 0;
        let unavailable = self.1.load(Ordering::SeqCst);
        Box::pin(async move {
            tokio::task::yield_now().await;
            if unavailable {
                return Err(RecordsDenied::Unavailable);
            }
            Ok(first)
        })
    }
    fn claim<'a>(
        &'a self,
        _: &'a AbiCaller<'_>,
        _: &'a [u8],
        _: u64,
    ) -> BoxFut<'a, Result<bool, RecordsDenied>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async { Ok(true) })
    }
}

struct Port {
    calls: AtomicUsize,
    not_mine: bool,
    native: bool,
}
fn unsupported<'a, T: Send + 'a>() -> BoxFut<'a, Result<T, PortError>> {
    Box::pin(async {
        Err(PortError::Call(
            busbar_plugin_sdk::fail::CallError::NotDeclared,
        ))
    })
}
impl AuthPort for Port {
    fn facts(&self) -> u64 {
        0
    }
    fn cred_headers(&self) -> &[Box<str>] {
        &[]
    }
    fn issued_kind(&self) -> Option<&str> {
        None
    }
    fn verify<'a>(&'a self, _: CallCx, req: &AuthIn<'_>, _: Option<&[u8]>) -> Verify<'a> {
        if self.native {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let accepted = req.body == b"admin-body";
            let mut records = Reply::new();
            records.put_text(tag::ID_SUBJECT, "client").unwrap();
            records.put_text(tag::ID_GROUP, "reader").unwrap();
            records
                .put_pod_tail(
                    busbar_plugin_sdk::auth::tag::REPLAY,
                    &U64Rec { value: 60 },
                    b"nonce",
                )
                .unwrap();
            let VerifyOk::Identity(identity) =
                decode_verify_ok(Records::new(records.as_bytes())).unwrap()
            else {
                panic!("identity")
            };
            return Verify::Io(Box::pin(async move {
                tokio::task::yield_now().await;
                Ok(if accepted {
                    VerifyAnswer::Identity(identity)
                } else {
                    VerifyAnswer::Refused {
                        code: busbar_plugin_sdk::auth::BAD_CREDENTIAL,
                        text: "body".into(),
                    }
                })
            }));
        }
        assert_eq!(req.path, "/resource");
        assert_eq!(req.body, b"body");
        assert_eq!(req.peer, "peer");
        assert_eq!(req.tls_peer_cert, b"certificate");
        self.calls.fetch_add(1, Ordering::SeqCst);
        if self.not_mine {
            return Verify::Done(Ok(VerifyAnswer::NotMine));
        }
        let mut records = Reply::new();
        records.put_text(tag::ID_SUBJECT, "client").unwrap();
        records
            .put_pod_tail(
                busbar_plugin_sdk::auth::tag::REPLAY,
                &U64Rec { value: 60 },
                b"nonce",
            )
            .unwrap();
        let VerifyOk::Identity(identity) =
            decode_verify_ok(Records::new(records.as_bytes())).unwrap()
        else {
            panic!("identity");
        };
        Verify::Done(Ok(VerifyAnswer::Identity(identity)))
    }
    fn login<'a>(
        &'a self,
        _: CallCx,
        _: LoginIn<'a>,
    ) -> BoxFut<'a, Result<LoginAnswer, PortError>> {
        unsupported()
    }
    fn outbound<'a>(
        &'a self,
        _: CallCx,
        _: &'a UpstreamIn<'a>,
    ) -> BoxFut<'a, Result<OutboundAnswer, PortError>> {
        unsupported()
    }
    fn refresh<'a>(&'a self, _: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>> {
        unsupported()
    }
    fn serve<'a>(
        &'a self,
        _: CallCx,
        _: &'a ServeIn<'a>,
    ) -> BoxFut<'a, Result<ServeOut, PortError>> {
        unsupported()
    }
}

fn instance(id: u64, port: Arc<Port>) -> Arc<AuthInstance> {
    Arc::new(AuthInstance {
        opened: OpenedAuth {
            who: Namespace {
                plugin: "verified-image".into(),
                name: format!("provider-{id}").into(),
                instance: id,
                slot: 4,
            },
            port,
            methods: busbar_plugin_sdk::auth::M_VERIFY,
            out_of_process: false,
            limits: InstanceLimits::default(),
        },
        keys: Arc::new(KeyRefresh::new(Duration::from_secs(30))),
        holds: Box::default(),
    })
}

/// What the fixture's nest route answers: a nest that got this far passed every check of the request it is for.
const REACHED: &str = "the nest reached the generation's route";
struct NoChildren;
impl NestRoute for NoChildren {
    fn nest(&self, _: InvocationContext, _: Nest, done: NestDone) {
        done(crate::host_services::NestReply::Unserved(REACHED));
    }
}
struct Post;
impl EndPost for Post {
    fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
}

struct Fixture {
    route: Arc<NativeDataRoute>,
    connection: PhysicalConnection,
    budget: Arc<ProcessAdmission>,
    replay: Arc<Owners>,
    calls: Arc<Port>,
    _native: NativeInvocationAdmission,
}
fn fixture(allowed: bool) -> Fixture {
    fixture_with(allowed, true, Vec::new())
}

fn fixture_with(
    allowed: bool,
    selects: bool,
    limits: Vec<crate::config::groups::LimitCfg>,
) -> Fixture {
    fixture_of(allowed, selects, limits, false)
}

/// `selects`: the route declares a resource kind (its plane selects); otherwise it selects none
/// and is admitted through the plane's `request`. `limits`: the key's group's limits. `open`: the
/// data chain is the operator's explicitly empty `auth.chain: []`.
fn fixture_of(
    allowed: bool,
    selects: bool,
    limits: Vec<crate::config::groups::LimitCfg>,
    open: bool,
) -> Fixture {
    fixture_editing(allowed, selects, limits, open, |_| {})
}

/// [`fixture_of`] whose deployment `edit` changes before it serves.
fn fixture_editing(
    allowed: bool,
    selects: bool,
    limits: Vec<crate::config::groups::LimitCfg>,
    open: bool,
    edit: impl FnOnce(&mut crate::state::App),
) -> Fixture {
    fixture_charging(allowed, selects, limits, open, edit, None)
}

/// [`fixture_editing`] whose route's plane states `charges` (`None`: no item, every class).
fn fixture_charging(
    allowed: bool,
    selects: bool,
    limits: Vec<crate::config::groups::LimitCfg>,
    open: bool,
    edit: impl FnOnce(&mut crate::state::App),
    charges: Option<&[Box<str>]>,
) -> Fixture {
    let caller = Caller::for_test(Arc::from("plane/test"), KindCode::Plane);
    let core = Arc::new(KernelServices::new());
    let native = core.admit_native_invocation(&caller).unwrap();
    let generation = Arc::new(ServingGeneration::try_new(core, Arc::new(NoChildren)).unwrap());
    let mut app = (*app()).clone();
    crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    app.config_generation.store(7, Ordering::Release);
    app.rebind(BTreeMap::from([(
        "provider-42".into(),
        BTreeMap::from([(
            "reader".into(),
            crate::config::RoleBindingCfg {
                group: Some("g".into()),
                admin_scope: None,
                verbs: None,
                plane_grants: BTreeMap::from([(
                    "allowed_pools".into(),
                    vec![if allowed { "chat" } else { "other" }.into()],
                )]),
                caller_credential_sets: Vec::new(),
            },
        )]),
    )]));
    // The open relay's principal earns its key like any other identity: from its binding
    // (decision 11). This one keeps 1.5.5's reach: every pool, no group.
    app.role_bindings_mut().insert(
        crate::auth::native_chain::ANONYMOUS.into(),
        BTreeMap::from([(
            crate::config::auth::UNGOVERNED_ROLE.into(),
            crate::config::RoleBindingCfg {
                group: None,
                admin_scope: None,
                verbs: None,
                plane_grants: BTreeMap::new(),
                caller_credential_sets: Vec::new(),
            },
        )]),
    );
    app.cost = Arc::new(crate::cost::CostBasis::resolve_parts(
        None,
        1,
        &BTreeMap::from([(
            "g".into(),
            GroupCfg {
                enabled: true,
                limits,
                ..Default::default()
            },
        )]),
    ));
    edit(&mut app);
    let app = Arc::new(app);
    // The fixture's route as its plane states it: a principal data route that opens a unit, and
    // selects `pool` when the fixture has an inventory. The mounted route and the bound route
    // below carry this one record.
    let record = {
        use crate::auth::route_record::{Money, RouteClass, RouteRecord, Scope, Who};
        RouteRecord::stated(
            RouteClass::Data,
            Who::PRINCIPAL,
            if selects {
                Scope::selected(&["pool"])
            } else {
                Scope::none()
            },
            Money::Unit,
        )
        .with_charges(charges)
    };
    let mounted = Mounted {
        record: record.clone(),
        route: 3,
        methods: METHOD_POST,
        flags: 0,
        auth: route_who::PRINCIPAL,
        effective: route_who::PRINCIPAL,
        pattern: "/resource".into(),
        catalog: false,
        resource_kinds: if selects {
            vec![Box::<str>::from("pool")].into()
        } else {
            Vec::<Box<str>>::new().into()
        },
    };
    let line = Line {
        route: Route {
            methods: METHOD_POST,
            path_form: PATH_EXACT,
            path: "/resource".into(),
            fields: vec![],
            rung: 3,
        },
        claimant: Claimant::Plane("plane/test".into()),
        auth: LineAuth::Chain(
            vec!["provider-42".into()],
            busbar_contract::route::AuthPoints::EMPTY,
        ),
        upgrade: None,
        offered: busbar_contract::route::AuthPoints::EMPTY,
    };
    let port: Arc<dyn busbar_ports::transport::TransportPort> = Arc::new(Transport);
    let plan = PhysicalPlan::new(
        "listen".into(),
        port.clone(),
        GuestList::seal(vec![line.clone()]).unwrap(),
        vec![
            RouteBinding::plane(line, caller.clone(), mounted, vec!["provider-42".into()]).unwrap(),
        ],
    )
    .unwrap();
    let binding = plan.routes()[0].clone();
    let prepared = Arc::new(
        PreparedListener::new(
            &app,
            &crate::plugin_routes::PluginRouteTable::empty(),
            vec![],
            vec![],
            None,
            false,
        )
        .unwrap()
        .with_physical(plan)
        .unwrap(),
    );
    let listener = PhysicalListener::new(
        Arc::new(AppHandle::new(app.clone())),
        "listen".into(),
        port,
        AdmissionClass::Data,
        Arc::new(move |_, slot| (slot == "listen").then(|| prepared.clone())),
    )
    .unwrap();
    let upstream = Arc::new(crate::upstreams::UpstreamDef {
        resource: None,
        name: "shared".into(),
        allow_private: false,
        insecure_transport: None,
        url: Some("https://example.invalid/".into()),
        command: None,
        tls: crate::upstreams::UpstreamTls {
            pin_spki: vec![],
            client_identity: None,
            trust: None,
        },
        auth: None,
    });
    let upstreams = Arc::new(crate::upstreams::ConfiguredUpstreams::from_definitions(
        BTreeMap::from([("shared".into(), upstream)]),
    ));
    let targets: crate::plane_driver::port_egress::Targets = Arc::new(|pool, member| {
        if pool != "chat" || member != "plane/test\u{1f}shared" {
            return None;
        }
        let mut target = crate::plane_driver::port_egress::MemberTarget::bare();
        target.registered_upstream = Some("shared".into());
        Some(target)
    });
    let inventory = ResourceInventory::build(
        &caller,
        7,
        vec!["pool".into()],
        vec![ResourceFact {
            scope: ScopeRef {
                kind: "pool".into(),
                value: "chat".into(),
            },
            forwards: vec![ForwardFact {
                descriptor: 1,
                member_set: "chat".into(),
                member: "plane/test\u{1f}shared".into(),
                upstream: "shared".into(),
                wire_format: "".into(),
                wire_name: "".into(),
                method: "POST".into(),
                target: "/generate".into(),
            }],
        }],
        upstreams,
        targets,
        1 << 20,
    )
    .unwrap();
    let replay = Arc::new(Owners(AtomicUsize::new(0), AtomicBool::new(false)));
    let calls = Arc::new(Port {
        calls: AtomicUsize::new(0),
        not_mine: false,
        native: true,
    });
    let owners = Arc::new(AuthOwners {
        issued: replay.clone(),
        replay: replay.clone(),
        cache: Arc::new(Verdicts::new(VerdictPolicy::DEFAULT)),
    });
    let chain = Arc::new(if open {
        NativeChain::data_admitting_anonymous(7, Vec::new(), owners).unwrap()
    } else {
        NativeChain::data(7, vec![instance(42, calls.clone())], owners).unwrap()
    });
    // Assemble only candidate configuration here. Every request proof below uses the public
    // physical factory, real charged selection, concrete verifier, publication and replay.
    let admission = crate::auth::admission_table::admission_of(&record);
    let withheld = withheld_carriers(&chain);
    let route = Arc::new(NativeDataRoute {
        ticket: None,
        root_term: None,
        withheld_names: crate::auth::native_chain::HeaderNames::of(
            withheld.iter().map(|carrier| &**carrier),
        ),
        withheld,
        audience: None,
        public_url: None,
        challenge: None,
        record,
        admission,
        binding,
        caller,
        cost: app.cost.clone(),
        owners: DataRouteOwners {
            generation,
            inventory: selects.then_some(inventory),
            chain,
            keys: Arc::default(),
            routes: Arc::new(RequestRoutes::new("plane/test", None, None, None).unwrap()),
            listing_kinds: Arc::default(),
        },
    });
    Fixture {
        route,
        connection: listener.connect(accepted()),
        budget: ProcessAdmission::with_limits(8, 1 << 20, 1 << 18),
        replay,
        calls,
        _native: native,
    }
}
/// The plane's RESOURCE_SELECT answer a selecting route's test selector returns.
type Wire = Vec<u8>;

fn arrival(f: &Fixture, stream: u64) -> (CompletingPhysicalRequest, Wire, CallCx, StreamOwner) {
    arrival_with_fields(f, stream, Vec::new())
}

fn arrival_with_fields(
    f: &Fixture,
    stream: u64,
    fields: Vec<(String, Vec<u8>)>,
) -> (CompletingPhysicalRequest, Wire, CallCx, StreamOwner) {
    arrival_with(f, stream, fields, b"admin-body")
}

/// `body`: the fixture's verifier accepts exactly `admin-body`; any other body is unauthenticated.
fn arrival_with(
    f: &Fixture,
    stream: u64,
    fields: Vec<(String, Vec<u8>)>,
    body: &[u8],
) -> (CompletingPhysicalRequest, Wire, CallCx, StreamOwner) {
    let arrival =
        crate::inbound::native::Arrival::at(crate::store::monotonic_ns(), Duration::from_secs(30))
            .unwrap();
    let deadline = arrival.deadline();
    let (request, owner) = f
        .connection
        .head(
            stream,
            {
                let mut head = crate::inbound::Head::default();
                head.method = "POST".into();
                head.target = "/resource".into();
                head.fields = fields.into();
                head
            },
            f.budget.try_enter(AdmissionClass::Data).unwrap(),
            Some(arrival),
        )
        .unwrap();
    let credit = request.binding().request().try_reserve(body.len()).unwrap();
    let request = request
        .finish_input(SecureVec::from(body), credit)
        .unwrap()
        .begin_completion()
        .unwrap();
    let binding = request.binding();
    let mut wire = Reply::new();
    busbar_plugin_sdk::resource_admission::write_selection(
        &mut wire,
        &[busbar_plugin_sdk::resource_admission::Scope {
            kind: "pool",
            value: "chat",
        }],
    )
    .unwrap();
    let cx = CallCx {
        deadline,
        request_id: binding.invocation().request_id().get(),
        stack: Default::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    };
    (request, wire.as_bytes().to_vec(), cx, owner)
}

#[tokio::test]
async fn native_data_selected_scope_denial_never_claims_replay() {
    let f = fixture(false);
    let (request, selected, cx, _owner) = arrival(&f, 1);
    let pending = f.route.prepare_test(request, selected, cx).await.unwrap();
    // A verified key that does not hold the selected pool is refusal row 10 (403), never the
    // unverified 401: the caller was verified before the selection was judged.
    assert!(matches!(pending.complete().await, Err(DataRefused::Scope)));
    assert_eq!(
        DataRefused::Scope.refusal(true),
        Some(crate::auth::admission_table::Refusal::ScopeDenied)
    );
    assert_eq!(f.calls.calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.replay.0.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn native_data_preparation_latch_is_spent_before_verification() {
    let f = fixture(true);
    let (mut request, _selected, _cx, _owner) = arrival(&f, 1);
    let binding = request.binding().clone();
    let preparation = request.begin_data_preparation().unwrap();
    assert!(request.begin_data_preparation().is_err());
    assert_eq!(f.calls.calls.load(Ordering::SeqCst), 0);
    assert_eq!(f.replay.0.load(Ordering::SeqCst), 0);
    drop(preparation);
    assert!(binding.check_live().is_err());
    assert!(request.begin_data_preparation().is_err());
    assert_eq!(f.calls.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn native_data_policy_denial_retains_original_physical_completion() {
    let f = fixture(false);
    let (mut request, selected, cx, _owner) = arrival(&f, 1);
    let binding = request.binding().clone();
    let preparation = request.begin_data_preparation().unwrap();
    let pending = f
        .route
        .prepare(preparation, cx)
        .await
        .unwrap()
        .select(|_, _| Ok(Ok(selected)))
        .unwrap();
    let Err(DataPreparationFailed::Denied(denied)) = pending.complete().await else {
        panic!("expected an actual scope denial");
    };
    // The key is verified and refused for what it selected: refusal row 10, after verification.
    assert_eq!(denied.decision(), DataRefused::Scope);
    assert!(denied.decision().after_verification());
    assert!(Arc::ptr_eq(denied.binding(), &binding));
    assert!(request.begin_data_preparation().is_err());
    let refusal = request.refuse_data(denied).unwrap();
    assert!(Arc::ptr_eq(refusal.binding(), &binding));
    assert!(binding.check_live().is_err());
    assert!(binding.check_executing().is_err());
    assert_eq!(f.calls.calls.load(Ordering::SeqCst), 1);
    assert_eq!(f.replay.0.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn native_data_without_node_audit_custody_refuses_before_money_or_effects() {
    let f = fixture(true);
    let (request, selected, cx, _owner) = arrival(&f, 1);
    let binding = request.binding().clone();
    let authorized = f
        .route
        .prepare_test(request, selected, cx)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    let allocation = NativeDataAllocation::register(authorized).unwrap();
    let context = allocation.context().clone();
    let gov = Arc::new(
        crate::governance::GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let money = Arc::new(PlaneMoney::new(gov, Arc::new(Post)));
    let book = money.clone();
    let commits = Arc::new(AtomicUsize::new(0));
    let observed = commits.clone();
    let pending = Arc::new(allocation.into_pending(move |receipt| {
        observed.fetch_add(1, Ordering::SeqCst);
        let admitted = book
            .admit_existing(
                receipt.begin().unwrap(),
                Arc::from(Vec::<String>::new()),
                FeeRefund::CallerStatus,
            )
            .unwrap();
        Ok(ordinary_unit(&book, admitted, None))
    }));
    let calls = PlaneCalls(AtomicUsize::new(0), true);
    let task = begin_task(&calls, &pending);
    let declaration = task.request_declaration().unwrap();
    assert!(
        pending
            .pending()
            .admit::<crate::plane_driver::port_serve::NoWalk>(None, None, declaration)
            .is_err(),
        "original physical and money owners cannot replace Node audit custody"
    );
    assert_eq!(commits.load(Ordering::SeqCst), 0);
    assert_eq!(money.open_units(), 0);
    assert!(!context.effects_allowed());
    assert!(binding.check_executing().is_err());
    assert!(pending.execution().is_none());
}

#[tokio::test]
async fn native_data_replay_store_error_is_not_confirmed_duplicate() {
    let f = fixture(true);
    f.replay.1.store(true, Ordering::SeqCst);
    let (request, selected, cx, _owner) = arrival(&f, 1);
    let binding = request.binding().clone();
    let pending = f.route.prepare_test(request, selected, cx).await.unwrap();
    let result = pending.complete().await;
    assert!(result.is_err());
    assert!(
        !matches!(result, Err(DataRefused::Replay)),
        "an unavailable original Store claim is not a confirmed duplicate"
    );
    assert_eq!(f.replay.0.load(Ordering::SeqCst), 1);
    assert!(binding.check_executing().is_err());
}

#[tokio::test]
async fn native_data_keeps_gate_closed_until_actual_money_and_physical_join() {
    let f = fixture(true);
    let (request, selected, cx, owner) = arrival(&f, 1);
    let binding = request.binding().clone();
    let authorized = f
        .route
        .prepare_test(request, selected, cx)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    assert!(binding.check_executing().is_err());
    let mut allocation = NativeDataAllocation::register(authorized).unwrap();
    let audit = audit_custody(&mut allocation);
    let audit_context = audit.owner.context().clone();
    let context = allocation.context().clone();
    assert!(context.is_live());
    assert!(!context.effects_allowed());
    let gov = Arc::new(
        crate::governance::GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let money = Arc::new(PlaneMoney::new(gov, Arc::new(Post)));
    let book = money.clone();
    assert!(context
        .generation()
        .core()
        .units()
        .ticketed(context.unit(), None));
    let observed = context.clone();
    let pending = allocation.into_pending(move |receipt| {
        let admitted = book
            .admit_existing(
                receipt.begin().unwrap(),
                Arc::from(Vec::<String>::new()),
                FeeRefund::CallerStatus,
            )
            .unwrap();
        assert!(observed.is_live());
        assert!(
            !observed.effects_allowed(),
            "money CAS alone must not open DATA effects"
        );
        assert!(!admitted.is_live());
        assert!(
            observed
                .generation()
                .core()
                .units()
                .take_ticket(observed.unit())
                .is_none(),
            "direct UnitRecords must enforce the same gate"
        );
        Ok(ordinary_unit(&book, admitted, Some(&audit_context)))
    });
    let pending = Arc::new(pending);
    let calls = PlaneCalls(AtomicUsize::new(0), true);
    let mut task = begin_task(&calls, &pending);
    let declaration = task.request_declaration().unwrap();
    pending
        .pending()
        .admit::<crate::plane_driver::port_serve::NoWalk>(None, None, declaration)
        .unwrap();
    task.bind_admission(pending.pending()).unwrap();
    assert_eq!(calls.0.load(Ordering::SeqCst), 1);
    task.end(&DataEffects(&pending)).unwrap();
    drop(task);
    assert!(context.effects_allowed());
    assert!(binding.check_executing().is_ok());
    assert_eq!(
        context
            .generation()
            .core()
            .units()
            .take_ticket(context.unit()),
        None,
        "descriptor execution cannot authorize generic ticket access"
    );
    assert_generic_effects_refused(&context);
    assert!(pending.execution().unwrap().money().is_live());
    assert!(
        pending
            .execution()
            .unwrap()
            .physical
            .start_execution(pending.execution().unwrap())
            .is_err(),
        "start is one-shot"
    );
    assert_eq!(f.replay.0.load(Ordering::SeqCst), 1);
    assert_eq!(f.calls.calls.load(Ordering::SeqCst), 1);
    let receipt = pending.execution().unwrap().money().clone();
    drop(pending);
    assert!(!context.is_live());
    assert!(!context.effects_allowed());
    assert!(binding.check_executing().is_err());
    let ended = crate::plane_driver::UnitEnd {
        caller_status: 499,
        cut: false,
        refused_unspent: true,
    };
    assert!(money.settle_admitted(&receipt, ended).unwrap());
    assert!(!money.settle_admitted(&receipt, ended).unwrap());
    assert_eq!(money.open_units(), 0);
    drop(owner);
}

#[tokio::test]
async fn native_data_billing_books_keep_registered_key_and_generation_without_reminting() {
    let f = fixture(true);
    let (request, selected, cx, _owner) = arrival(&f, 1);
    let authorized = f
        .route
        .prepare_test(request, selected, cx)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    let allocation = NativeDataAllocation::register(authorized).unwrap();
    let gov = Arc::new(
        crate::governance::GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let money = Arc::new(PlaneMoney::new(gov.clone(), Arc::new(Post)));
    let keys = Arc::new(crate::door::UnitKeyMint::default());
    let billing = crate::plane_driver::port_billing::PortBilling::new(
        money.clone(),
        gov,
        keys.clone(),
        Arc::new(crate::plane_driver::CoreAudit),
    );
    let unit = billing
        .allocated_data(&allocation, Arc::from(Vec::<String>::new()))
        .unwrap();
    assert_eq!(unit.ctx.key.get(), allocation.context().unit());
    assert_eq!(
        Some(unit.ctx.generation),
        allocation.context().generation().routing_generation()
    );
    assert_eq!(
        keys.mint().get(),
        1,
        "attaching books must not consume another unit identity"
    );
    assert_eq!(
        money.open_units(),
        0,
        "book attachment is not monetary admission"
    );
    assert!(!allocation.context().effects_allowed());
    allocation.context().retire();
    assert!(billing
        .allocated_data(&allocation, Arc::from(Vec::<String>::new()))
        .is_err());
}

#[tokio::test]
async fn native_data_cancellation_between_verification_and_replay_grants_nothing() {
    let f = fixture(true);
    let (request, selected, cx, owner) = arrival(&f, 1);
    let pending = f.route.prepare_test(request, selected, cx).await.unwrap();
    drop(owner);
    assert!(matches!(
        pending.complete().await,
        Err(DataRefused::Cancelled)
    ));
    assert_eq!(f.replay.0.load(Ordering::SeqCst), 0);
}

/// What a selector double was lent: the request's path, body and header names.
#[derive(Default)]
struct Lent {
    calls: usize,
    path: String,
    body: Vec<u8>,
    headers: Vec<String>,
}

fn lend(
    lent: &Mutex<Lent>,
    frozen: &FrozenRequest,
    withheld: &[Box<str>],
    wire: Vec<u8>,
) -> crate::resource_admission::Selection {
    frozen.with_selection_input(withheld, |input, body| {
        let mut lent = lent.lock().unwrap();
        lent.calls += 1;
        lent.path = input.path.to_owned();
        lent.body = body.to_vec();
        lent.headers = input
            .headers
            .iter()
            .map(|field| field.name.get().to_ascii_lowercase())
            .collect();
        Ok(wire)
    })
}

#[tokio::test]
async fn native_data_unauthenticated_request_is_lent_nothing_and_a_verified_one_no_carrier() {
    let f = fixture(true);
    let fields = vec![
        ("authorization".to_owned(), b"Bearer secret".to_vec()),
        ("x-trace".to_owned(), b"1".to_vec()),
    ];
    // Unauthenticated: the credential is refused, and a refused request has no `PendingData`, so
    // its selector can never be reached; the double records nothing.
    let lent = Mutex::new(Lent::default());
    let (mut request, wire, cx, _owner) = arrival_with(&f, 1, fields.clone(), b"forged-body");
    let preparation = request.begin_data_preparation().unwrap();
    let refused = f.route.prepare(preparation, cx).await;
    let Err(failed) = refused else {
        panic!("an unauthenticated request verified")
    };
    assert_eq!(failed.reason(), DataRefused::Credential);
    assert_eq!(lent.lock().unwrap().calls, 0);
    drop(wire);
    // Verified: lent once, after verification, its path and body, never a carrier.
    let (mut request, wire, cx, _owner) = arrival_with(&f, 2, fields, b"admin-body");
    let preparation = request.begin_data_preparation().unwrap();
    let pending = f.route.prepare(preparation, cx).await.unwrap();
    assert_eq!(
        f.calls.calls.load(Ordering::SeqCst),
        2,
        "verified before any lending"
    );
    assert_eq!(lent.lock().unwrap().calls, 0);
    let pending = pending
        .select(|frozen, withheld| lend(&lent, frozen, withheld, wire))
        .unwrap();
    let lent = lent.into_inner().unwrap();
    assert_eq!(lent.calls, 1);
    assert_eq!(lent.path, "/resource");
    assert_eq!(lent.body, b"admin-body");
    assert_eq!(lent.headers, vec!["x-trace".to_owned()]);
    assert!(pending.complete().await.is_ok());
}

#[tokio::test]
async fn native_data_publication_before_final_gate_prevents_replay() {
    let f = fixture(true);
    let (request, selected, cx, _owner) = arrival(&f, 1);
    let handle = request.binding().handle().clone();
    let pending = f.route.prepare_test(request, selected, cx).await.unwrap();
    handle.swap(app()).await;
    assert!(matches!(pending.complete().await, Err(DataRefused::Policy)));
    assert_eq!(f.replay.0.load(Ordering::SeqCst), 0);
}

/// The final gate refuses a request whose deployment epoch is no longer the chain's: that is the
/// binding's refusal (the request outlived the generation it was prepared under), and the gate
/// records it as `Binding`, not the `Policy` its closure starts from. Before any replay key is spent.
#[tokio::test]
async fn native_data_epoch_mismatch_at_the_final_gate_is_refused_as_binding() {
    let f = fixture(true);
    let (request, selected, cx, _owner) = arrival(&f, 1);
    let deployment = request.binding().app().clone();
    let pending = f.route.prepare_test(request, selected, cx).await.unwrap();
    deployment.config_generation.store(8, Ordering::Release);
    assert!(matches!(
        pending.complete().await,
        Err(DataRefused::Binding)
    ));
    assert_eq!(f.replay.0.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn native_data_reset_after_authorization_cannot_register_effects() {
    let f = fixture(true);
    let (request, selected, cx, owner) = arrival(&f, 1);
    let binding = request.binding().clone();
    let authorized = f
        .route
        .prepare_test(request, selected, cx)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    assert!(f.connection.cancel(&owner));
    assert!(NativeDataAllocation::register(authorized).is_err());
    assert!(binding.check_executing().is_err());
    assert_eq!(f.replay.0.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn native_data_reset_after_registration_closes_the_exact_context() {
    let f = fixture(true);
    let (request, selected, cx, owner) = arrival(&f, 1);
    let binding = request.binding().clone();
    let authorized = f
        .route
        .prepare_test(request, selected, cx)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    let allocation = NativeDataAllocation::register(authorized).unwrap();
    let context = allocation.context().clone();
    let pending =
        Arc::new(allocation.into_pending(|_| panic!("reset request must not acquire money")));
    let calls = PlaneCalls(AtomicUsize::new(0), true);
    let task = begin_task(&calls, &pending);
    let declaration = task.request_declaration().unwrap();
    assert!(f.connection.cancel(&owner));
    assert!(pending
        .pending()
        .admit::<crate::plane_driver::port_serve::NoWalk>(None, None, declaration)
        .is_err());
    drop(task);
    assert!(pending.execution().is_none());
    assert!(!context.effects_allowed());
    assert!(binding.check_executing().is_err());
    drop(pending);
    assert!(!context.is_live());
}

#[tokio::test]
async fn native_data_uncertain_replay_cancellation_never_opens_execution() {
    let f = fixture(true);
    let (request, selected, cx, owner) = arrival(&f, 1);
    let binding = request.binding().clone();
    let pending = f.route.prepare_test(request, selected, cx).await.unwrap();
    let mut completion = Box::pin(pending.complete());
    assert!(futures::poll!(completion.as_mut()).is_pending());
    assert_eq!(f.replay.0.load(Ordering::SeqCst), 1);
    drop(owner);
    assert!(matches!(completion.await, Err(DataRefused::Cancelled)));
    assert!(binding.check_executing().is_err());
    assert_eq!(
        f.replay.0.load(Ordering::SeqCst),
        1,
        "uncertain claim is never retried"
    );
}

#[tokio::test]
async fn native_data_publication_after_lease_retains_original_authority() {
    let f = fixture(true);
    let (request, selected, cx, _owner) = arrival(&f, 1);
    let binding = request.binding().clone();
    let pending = f.route.prepare_test(request, selected, cx).await.unwrap();
    let mut completion = Box::pin(pending.complete());
    assert!(futures::poll!(completion.as_mut()).is_pending());
    binding.handle().swap(app()).await;
    let authorized = completion.await.unwrap();
    let allocation = NativeDataAllocation::register(authorized).unwrap();
    assert!(allocation.context().is_live());
    assert!(!allocation.context().effects_allowed());
    drop(allocation);
    assert!(binding.check_live().is_err());
    assert_eq!(f.replay.0.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn native_data_final_physical_join_refuses_foreign_request() {
    let f = fixture(true);
    let (request, selected, cx, _owner) = arrival(&f, 1);
    let authorized = f
        .route
        .prepare_test(request, selected, cx)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    let (authorization, _original_owner) = authorized.into_parts();
    let (foreign, _selected, _, _foreign_owner) = arrival(&f, 2);
    let binding = foreign.binding().clone();
    assert!(matches!(
        foreign.complete(authorization),
        Err(crate::inbound::native::ArrivalRefusal::ForeignInput)
    ));
    assert!(binding.check_executing().is_err());
}

#[tokio::test]
async fn native_data_scans_later_duplicate_bound_carrier_before_verification() {
    // The DPoP scheme and a key-bound bearer are the issuer owner's to name: link the test owner.
    crate::issuer::issuer_seam_tests::owner();
    for token in [
        "DPoP opaque",
        "Bearer eyJhbGciOiJub25lIn0.eyJjbmYiOnsiamt0IjoieCJ9fQ.x",
        "Bearer bbk_not_an_external_provider_credential",
    ] {
        let f = fixture(true);
        let (request, selected, cx, _owner) = arrival_with_fields(
            &f,
            1,
            vec![
                ("Authorization".into(), b"Bearer harmless-decoy".to_vec()),
                ("authorization".into(), token.as_bytes().to_vec()),
            ],
        );
        assert!(matches!(
            f.route.prepare_test(request, selected, cx).await,
            Err(DataRefused::Credential)
        ));
        assert_eq!(f.calls.calls.load(Ordering::SeqCst), 0);
        assert_eq!(f.replay.0.load(Ordering::SeqCst), 0);
    }
}

/// RFC 9449 s4.3 (9): a DPoP proof names the URL the request was received at. On an
/// audience-bound plane (a plane's `canonical_uri`, RFC 8707) the audience is the resource's name, and
/// its origin can differ from core's public URL, where the request actually arrives: the proof's
/// origin is the public URL. With no public URL configured the plane's own canonical URI is the
/// only URL the route can state.
#[tokio::test]
async fn audience_bound_route_names_the_public_url_in_its_dpop_proof() {
    let mut f = fixture(true);
    let route = Arc::get_mut(&mut f.route).unwrap();
    route.audience = Some(Arc::from("https://api.example.com/plane-a"));
    route.public_url = Some(Arc::from("https://gw.example.com"));
    assert_eq!(f.route.proof_url(), Some("https://gw.example.com"));
    let route = Arc::get_mut(&mut f.route).unwrap();
    route.public_url = None;
    assert_eq!(f.route.proof_url(), Some("https://api.example.com/plane-a"));
}

#[tokio::test]
async fn native_data_pending_liveness_tracks_physical_reset_before_task() {
    let f = fixture(true);
    let (request, selected, cx, owner) = arrival(&f, 1);
    let authorized = f
        .route
        .prepare_test(request, selected, cx)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    let allocation = NativeDataAllocation::register(authorized).unwrap();
    let pending = allocation.into_pending(|_| panic!("cancelled before request"));
    assert!(pending.is_live());
    assert!(f.connection.cancel(&owner));
    assert!(!pending.is_live());
}

/// A plane double: its `request` calls, and whether its route declares resource kinds.
struct PlaneCalls(AtomicUsize, bool);
impl crate::plane_driver::port_session::Calls for PlaneCalls {
    type Session = ();
    fn resource_scoped(&self, _: u32) -> bool {
        self.1
    }
    fn request(
        &self,
        request: &busbar_ports::plane::PlaneIn<'_>,
        body: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        assert_eq!(request.route, 3);
        assert_eq!(request.path, "/resource");
        assert_eq!(body, b"admin-body");
        self.0.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }
    fn piece(
        &self,
        _: &mut (),
        _: u32,
        _: u32,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Ok(())
    }
    fn rewrite(
        &self,
        _: &mut (),
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        panic!("no hooks")
    }
    fn end(
        &self,
        _: (),
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Ok(())
    }
    fn probe(
        &self,
        _: &busbar_ports::plane::TargetIn<'_>,
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        panic!("no probe")
    }
    fn render(
        &self,
        _: &busbar_ports::plane::PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        panic!("no render")
    }
    fn upstream(
        &self,
        _: &mut (),
        _: &busbar_ports::plane::TargetIn<'_>,
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        panic!("local fixture")
    }
}
struct DataEffects<'a>(&'a Arc<NativeDataPending>);
impl crate::plane_driver::port_session::Effects for DataEffects<'_> {
    fn data(&self) -> Option<&Arc<NativeDataPending>> {
        Some(self.0)
    }
    fn invocation(&self) -> Option<&InvocationContext> {
        Some(self.0.context())
    }
    fn admission(&self) -> Option<&Pending> {
        Some(self.0.pending())
    }
    fn emit(&self, _: u64, _: &[u8]) {
        panic!("no external effects in the preparatory phase")
    }
}
fn begin_task<'a, K: crate::plane_driver::port_session::Calls>(
    calls: &'a K,
    data: &Arc<NativeDataPending>,
) -> crate::plane_driver::port_session::Task<'a, K> {
    let effects = DataEffects(data);
    let withheld = data.withheld();
    let (task, _) = data
        .snapshot()
        .with_auth_input(|request| {
            // The plane is lent the request's fields minus the route's withheld carriers, as
            // `PortDriver::serve_admitted` lends them.
            let lent: Vec<_> = request
                .headers
                .iter()
                .filter(|field| {
                    !withheld
                        .iter()
                        .any(|carrier| carrier.eq_ignore_ascii_case(field.name.get()))
                })
                .copied()
                .collect();
            crate::plane_driver::port_session::Task::begin(
                calls,
                &busbar_ports::plane::PlaneIn {
                    route: data.route(),
                    flags: 0,
                    auth: route_who::PRINCIPAL,
                    method: request.method,
                    path: request.path,
                    query: request.query,
                    headers: &lent,
                    identity: data.identity().identity_records(),
                    request_id: data.binding().invocation().request_id().get(),
                    carrier: 0,
                    work: "",
                    ticket_record: &[],
                },
                request.body,
                &effects,
            )
        })
        .unwrap()
        .unwrap();
    task
}

fn assert_generic_effects_refused(context: &InvocationContext) {
    let nested: Arc<Mutex<Option<crate::host_services::NestReply>>> = Arc::default();
    let slot = Arc::clone(&nested);
    context.nest_child(
        context.plane_nest(busbar_contract::services::NestAsk {
            verb: "POST".into(),
            target: "/other".into(),
            body: vec![],
        }),
        Box::new(move |reply| *slot.lock().unwrap() = Some(reply)),
    );
    assert_eq!(
        nested.lock().unwrap().take(),
        Some(crate::host_services::NestReply::Unserved(
            crate::host_services::NEST_NO_UNIT
        )),
        "DATA cannot nest"
    );
    assert!(context
        .offload_hook(Box::new(|| panic!("DATA cannot run hooks")))
        .is_err());
}

#[tokio::test]
async fn native_data_task_refuses_substituted_physical_request_id() {
    let f = fixture(true);
    let (request, selected, cx, _owner) = arrival(&f, 1);
    let authorized = f
        .route
        .prepare_test(request, selected, cx)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    let pending = Arc::new(
        NativeDataAllocation::register(authorized)
            .unwrap()
            .into_pending(|_| panic!("foreign request id cannot acquire money")),
    );
    let calls = PlaneCalls(AtomicUsize::new(0), true);
    let effects = DataEffects(&pending);
    let answer = pending
        .snapshot()
        .with_auth_input(|request| {
            crate::plane_driver::port_session::Task::begin(
                &calls,
                &busbar_ports::plane::PlaneIn {
                    route: pending.route(),
                    flags: 0,
                    auth: route_who::PRINCIPAL,
                    method: request.method,
                    path: request.path,
                    query: request.query,
                    headers: request.headers,
                    identity: pending.identity().identity_records(),
                    request_id: cx.request_id + 1,
                    carrier: 0,
                    work: "",
                    ticket_record: &[],
                },
                request.body,
                &effects,
            )
        })
        .unwrap();
    assert!(matches!(
        answer,
        Err(crate::plane_driver::port_session::SessionError::NotDriven)
    ));
    assert_eq!(calls.0.load(Ordering::SeqCst), 0);
    assert!(pending.execution().is_none());
}

struct AuditFixtureDoor;
impl crate::inflight::ArrivalDoor for AuditFixtureDoor {
    fn arrival_hold(
        &self,
        principal: busbar_contract::caps::PrincipalId,
        token: &busbar_contract::caps::Grant<busbar_contract::caps::Admittance>,
    ) -> busbar_contract::caps::Hold {
        busbar_contract::caps::Hold::open(token, principal)
    }
}
struct AuditFixtureCustody {
    owner: crate::teller::native_data_audit::NativeAuditOwner,
    inflight: crate::inflight::InFlight,
    _credit: busbar_contract::storage::StorageCredit,
}
fn audit_custody(allocation: &mut NativeDataAllocation) -> Box<AuditFixtureCustody> {
    let credit = allocation
        .authorization
        .binding
        .request()
        .storage()
        .try_reserve(std::mem::size_of::<AuditFixtureCustody>())
        .unwrap();
    let owner = allocation
        .take_audit_registration()
        .unwrap()
        .bind(Arc::new(crate::teller::Kernel::new()))
        .unwrap();
    let mut custody = Box::new(AuditFixtureCustody {
        owner,
        inflight: crate::inflight::InFlight::new(1),
        _credit: credit,
    });
    custody
        .owner
        .enter(&custody.inflight, &AuditFixtureDoor, 1)
        .unwrap();
    custody
}

fn ordinary_unit(
    book: &Arc<PlaneMoney>,
    admitted: AdmittedRequest,
    original: Option<&crate::teller::UnitCtx>,
) -> AdmittedUnit {
    let rollback = book.admission_rollback(&admitted).unwrap();
    let ctx = original.cloned().unwrap_or(crate::teller::UnitCtx {
        call: busbar_contract::caps::CallId::UNBOUND,
        key: admitted.unit(),
        origin: busbar_contract::caps::OriginKind::Client,
        session: None,
        generation: crate::registry::Generation::FIRST,
        admin_listener: false,
        kernel_verb_only: false,
    });
    let unit = crate::plane_driver::port::Unit {
        ctx,
        money: crate::plane_driver::port_money::PortMoney::new(
            book.clone(),
            Arc::from(Vec::<String>::new()),
            Arc::new(crate::plane_driver::CoreAudit),
        ),
        journal: None,
    };
    AdmittedUnit::ordinary(admitted, unit, rollback).unwrap()
}

#[tokio::test]
async fn native_data_reset_after_money_rolls_back_exact_open_without_starting() {
    let f = fixture(true);
    let (request, selected, cx, owner) = arrival(&f, 1);
    let binding = request.binding().clone();
    let authorized = f
        .route
        .prepare_test(request, selected, cx)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    let mut allocation = NativeDataAllocation::register(authorized).unwrap();
    let audit = audit_custody(&mut allocation);
    let audit_context = audit.owner.context().clone();
    let context = allocation.context().clone();
    let gov = Arc::new(
        crate::governance::GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let money = Arc::new(PlaneMoney::new(gov, Arc::new(Post)));
    let book = money.clone();
    let pending = Arc::new(allocation.into_pending(move |receipt| {
        let admitted = book
            .admit_existing(
                receipt.begin().unwrap(),
                Arc::from(Vec::<String>::new()),
                FeeRefund::CallerStatus,
            )
            .unwrap();
        let admitted = ordinary_unit(&book, admitted, Some(&audit_context));
        assert_eq!(book.open_units(), 1);
        drop(owner); // Actual physical reset wins after the grant and before DATA starts.
        Ok(admitted)
    }));
    let calls = PlaneCalls(AtomicUsize::new(0), true);
    let task = begin_task(&calls, &pending);
    let declaration = task.request_declaration().unwrap();
    assert!(pending
        .pending()
        .admit::<crate::plane_driver::port_serve::NoWalk>(None, None, declaration)
        .is_err());
    assert_eq!(calls.0.load(Ordering::SeqCst), 1);
    assert!(pending.execution().is_none());
    assert!(binding.check_executing().is_err());
    assert!(!context.effects_allowed());
    assert!(!context.is_live());
    assert_eq!(
        money.open_units(),
        0,
        "failed physical start cannot strand its monetary Open"
    );
    assert_eq!(f.replay.0.load(Ordering::SeqCst), 1);
    drop(task);
    drop(pending);
}

fn limit(metric: crate::config::groups::LimitMetric) -> crate::config::groups::LimitCfg {
    crate::config::groups::LimitCfg {
        of: None,
        metric,
        amount: 0,
        per: Some(crate::config::groups::LimitWindow::Month),
        scope: None,
        on_exhaust: None,
        downgrade_to: None,
        on_exhaustion: None,
    }
}

/// What one request on a route that selects no resource came to: how often money was asked,
/// what it answered, and the books after it.
struct NoSelection {
    commits: usize,
    admitted: Result<(), SessionError>,
    open_units: usize,
    effects: bool,
    executing: bool,
    refusal: Option<ClientRefusal>,
    pending: Arc<NativeDataPending>,
}

/// One authenticated request on a route with no resource kinds, under the key's group
/// `limits`, through verification, its unit, the plane's `request` and core's money admission.
async fn no_selection_request(
    limits: Vec<crate::config::groups::LimitCfg>,
) -> (NoSelection, StreamOwner) {
    request_on(fixture_with(true, false, limits)).await
}

async fn request_on(f: Fixture) -> (NoSelection, StreamOwner) {
    let open = f.route.owners.chain.is_open();
    assert!(!f.route.selects());
    let (request, wire, cx, owner) = arrival(&f, 1);
    let binding = request.binding().clone();
    let authorized = f
        .route
        .prepare_test(request, wire, cx)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    let mut allocation = NativeDataAllocation::register(authorized).unwrap();
    let audit = audit_custody(&mut allocation);
    let audit_context = audit.owner.context().clone();
    let context = allocation.context().clone();
    let gov = Arc::new(
        crate::governance::GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    );
    let money = Arc::new(PlaneMoney::new(gov, Arc::new(Post)));
    let book = money.clone();
    let commits = Arc::new(AtomicUsize::new(0));
    let counted = commits.clone();
    let pending = Arc::new(allocation.into_pending(move |receipt| {
        counted.fetch_add(1, Ordering::SeqCst);
        let admitted = book
            .admit_existing(
                receipt.begin().unwrap(),
                Arc::from(Vec::<String>::new()),
                FeeRefund::CallerStatus,
            )
            .map_err(|_| ClientRefusal {
                status: 429,
                code: busbar_plugin_sdk::fail::refused::R_RATE_LIMITED,
                text: "rate limit exceeded".into(),
            })?;
        Ok(ordinary_unit(&book, admitted, Some(&audit_context)))
    }));
    assert!(pending.selected().is_none());
    let calls = PlaneCalls(AtomicUsize::new(0), false);
    let mut task = begin_task(&calls, &pending);
    assert_eq!(
        calls.0.load(Ordering::SeqCst),
        1,
        "the plane's `request` ran"
    );
    let declaration = task.request_declaration().unwrap();
    let admitted = pending
        .pending()
        .admit::<crate::plane_driver::port_serve::NoWalk>(None, None, declaration)
        .map(|_| ());
    let refusal = match &admitted {
        Err(SessionError::AdmissionRefused(refusal)) => Some(refusal.clone()),
        _ => None,
    };
    if admitted.is_ok() {
        task.bind_admission(pending.pending()).unwrap();
        task.end(&DataEffects(&pending)).unwrap();
    }
    drop(task);
    let result = NoSelection {
        commits: commits.load(Ordering::SeqCst),
        admitted,
        open_units: money.open_units(),
        effects: context.effects_allowed(),
        executing: binding.check_executing().is_ok(),
        refusal,
        pending,
    };
    // An open chain verifies nothing and claims no replay key.
    let verified = usize::from(!open);
    assert_eq!(f.replay.0.load(Ordering::SeqCst), verified);
    assert_eq!(f.calls.calls.load(Ordering::SeqCst), verified);
    drop(audit);
    (result, owner)
}

#[tokio::test]
async fn native_data_route_that_selects_nothing_is_admitted_with_one_unit_and_its_money() {
    let (served, _owner) = no_selection_request(Vec::new()).await;
    assert!(served.admitted.is_ok());
    assert_eq!(served.commits, 1, "money is asked exactly once");
    assert_eq!(served.open_units, 1, "the unit's money is open");
    assert!(served.effects);
    assert!(served.executing);
    let execution = served.pending.execution().unwrap();
    assert!(execution.selected().is_none());
}

/// FWD-GAP-1, MONEY (#42 with DESIGN-REFINE MONEY-DECLARED-UNITS): a member on a lane the rate
/// card in force names no price for is never dialled for a unit that charges money, while a
/// counted unit (its route charges no money unit) is priced at nothing whatever the card says, so
/// no lane is unpriced for it and its member is dialled. Both units are admitted through the real
/// session on a deployment whose card names only "priced"; the egress member walk asks exactly
/// this of the admitted `Pending` (`port_egress`, `Pending::lane_unpriced`). A route stating
/// `Money::None` never opens a unit (it is served unbilled, with no `Pending`), so the counted
/// unit here is the one a plane states: money moves, its charges name no class.
#[tokio::test]
async fn a_counted_unit_on_an_unpriced_lane_is_dialled_and_a_charging_one_is_not() {
    let priced_only = |app: &mut crate::state::App| {
        let card: BTreeMap<String, crate::config::RateEntryCfg> = BTreeMap::from([(
            "priced".to_string(),
            crate::config::RateEntryCfg::of([
                (busbar_contract::test_units::UNIT_INPUT, 2_000_000),
                (busbar_contract::test_units::UNIT_OUTPUT, 8_000_000),
            ]),
        )]);
        app.cost = Arc::new(crate::cost::CostBasis::resolve_parts(
            Some(&card),
            1,
            &BTreeMap::from([(
                "g".into(),
                GroupCfg {
                    enabled: true,
                    ..Default::default()
                },
            )]),
        ));
        assert!(!app.cost.lane_unpriced("priced"));
        assert!(app.cost.lane_unpriced("unpriced"));
    };
    let (charging, _charging_owner) = request_on(fixture_charging(
        true,
        false,
        Vec::new(),
        false,
        priced_only,
        None,
    ))
    .await;
    let (counted, _counted_owner) = request_on(fixture_charging(
        true,
        false,
        Vec::new(),
        false,
        priced_only,
        Some(&[][..]),
    ))
    .await;
    assert!(charging.admitted.is_ok(), "the charging unit is admitted");
    assert!(counted.admitted.is_ok(), "the counted unit is admitted");
    let charging = charging.pending.pending();
    let counted = counted.pending.pending();
    assert!(charging.admitted().unwrap().request.charges_money());
    assert!(!counted.admitted().unwrap().request.charges_money());

    assert!(
        charging.lane_unpriced("unpriced"),
        "a unit that charges money is never dialled on a lane the card does not price"
    );
    assert!(!charging.lane_unpriced("priced"));
    assert!(
        !counted.lane_unpriced("unpriced"),
        "a counted unit is priced at nothing: a lane the card does not price is still dialled"
    );
    assert!(!counted.lane_unpriced("priced"));
}

#[tokio::test]
async fn native_data_route_that_selects_nothing_is_refused_by_its_budget_and_its_rate_limit() {
    for metric in [
        crate::config::groups::LimitMetric::Budget,
        crate::config::groups::LimitMetric::Requests,
    ] {
        let (refused, _owner) = no_selection_request(vec![limit(metric)]).await;
        assert!(
            matches!(refused.admitted, Err(SessionError::AdmissionRefused(_))),
            "a zero {metric:?} limit refuses before any effect"
        );
        assert_eq!(refused.commits, 1);
        assert_eq!(refused.open_units, 0, "nothing is charged");
        assert!(!refused.effects);
        assert!(!refused.executing);
        assert!(refused.pending.execution().is_none());
        // The refusal keeps its custody: it is answered under the original physical request.
        let decision = refused.refusal.unwrap();
        assert!(refused.pending.take_refusal(&decision).is_ok());
    }
}

/// A route whose plane states no money unit (`charges: []`) is a counted unit: a key whose budget
/// is spent is admitted with no price and no budget judged, while the same route stating no
/// charges (every class) is refused on that budget.
#[tokio::test]
async fn a_route_that_charges_no_money_admits_a_key_with_a_spent_budget_as_a_counted_unit() {
    let spent = || vec![limit(crate::config::groups::LimitMetric::Budget)];
    let no_charges: &[Box<str>] = &[];
    let counted = fixture_charging(true, false, spent(), false, |_| {}, Some(no_charges));
    assert!(!counted.route.record.charges_money());
    let (served, _owner) = request_on(counted).await;
    assert!(
        served.admitted.is_ok(),
        "a counted unit is admitted past a spent budget"
    );
    assert_eq!(served.commits, 1);
    assert_eq!(served.open_units, 1, "the counted unit is open");
    assert!(served.effects);
    let request = &served
        .pending
        .pending()
        .admitted()
        .expect("the counted unit was admitted")
        .request;
    assert!(!request.charges_money(), "admitted as a counted unit");

    let charging = fixture_charging(true, false, spent(), false, |_| {}, None);
    assert!(charging.route.record.charges_money());
    let (refused, _owner) = request_on(charging).await;
    assert!(
        matches!(refused.admitted, Err(SessionError::AdmissionRefused(_))),
        "the same route charging every class is refused on the spent budget"
    );
    assert_eq!(refused.open_units, 0, "nothing is charged");
}

#[tokio::test]
async fn native_data_refusal_decided_before_money_keeps_its_custody_and_money_never_runs() {
    let f = fixture_with(true, false, Vec::new());
    let (request, wire, cx, _owner) = arrival(&f, 1);
    let authorized = f
        .route
        .prepare_test(request, wire, cx)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    let mut allocation = NativeDataAllocation::register(authorized).unwrap();
    let audit = audit_custody(&mut allocation);
    let commits = Arc::new(AtomicUsize::new(0));
    let counted = commits.clone();
    let pending = Arc::new(allocation.into_pending(move |_| {
        counted.fetch_add(1, Ordering::SeqCst);
        Err(ClientRefusal {
            status: 503,
            code: busbar_plugin_sdk::fail::refused::R_NO_ROUTE,
            text: "unreachable".into(),
        })
    }));
    let calls = PlaneCalls(AtomicUsize::new(0), false);
    let task = begin_task(&calls, &pending);
    let declaration = task.request_declaration().unwrap();
    // The session refused before asking money (the key's grant, the plane's own refusal).
    let decision = crate::plane_driver::port_admission::scope_refusal();
    assert_eq!(decision.status, 403);
    assert!(pending.take_refusal(&decision).is_ok());
    assert!(
        pending.take_refusal(&decision).is_err(),
        "the custody leaves once"
    );
    // Money can no longer run for it.
    assert!(pending
        .pending()
        .admit::<crate::plane_driver::port_serve::NoWalk>(None, None, declaration)
        .is_err());
    assert_eq!(commits.load(Ordering::SeqCst), 0);
    assert!(pending.execution().is_none());
    drop(task);
    drop(audit);
}

/// A DATA request that carries its credential in `Authorization` reaches the plane's `request`:
/// the plane is lent the fields minus that carrier, and the session accepts exactly that lent set.
#[tokio::test]
async fn native_data_request_with_a_withheld_carrier_reaches_the_planes_request() {
    let f = fixture_with(true, false, Vec::new());
    let fields = vec![
        ("authorization".to_owned(), b"Bearer plain".to_vec()),
        ("x-trace".to_owned(), b"1".to_vec()),
    ];
    let (request, wire, cx, _owner) = arrival_with_fields(&f, 1, fields);
    let authorized = f
        .route
        .prepare_test(request, wire, cx)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    let mut allocation = NativeDataAllocation::register(authorized).unwrap();
    let audit = audit_custody(&mut allocation);
    let pending = Arc::new(allocation.into_pending(|_| {
        Err(ClientRefusal {
            status: 503,
            code: busbar_plugin_sdk::fail::refused::R_NO_ROUTE,
            text: "unused".into(),
        })
    }));
    let calls = PlaneCalls(AtomicUsize::new(0), false);
    let task = begin_task(&calls, &pending);
    assert_eq!(
        calls.0.load(Ordering::SeqCst),
        1,
        "the plane's `request` ran"
    );
    drop(task);
    drop(audit);
}

#[tokio::test]
async fn native_data_open_chain_serves_the_anonymous_principal_through_admission() {
    // `auth.chain: []`: no credential is read and no verifier runs, as 1.5.5's open relay; the
    // request is still admitted with its unit and money, as the anonymous key.
    let (served, _owner) = request_on(fixture_of(true, false, Vec::new(), true)).await;
    assert!(served.admitted.is_ok());
    assert_eq!(served.commits, 1);
    assert_eq!(served.open_units, 1);
    assert!(served.effects);
    assert!(served.executing);
    let execution = served.pending.execution().unwrap();
    assert_eq!(
        execution.principal().id,
        crate::auth::native_chain::ANONYMOUS
    );
    assert!(execution.principal().allowed_scopes.is_none());
    assert_eq!(execution.principal().group, None);
    assert_eq!(
        execution.identity().subject(),
        crate::auth::native_chain::ANONYMOUS
    );
    assert_eq!(
        served
            .pending
            .context()
            .principal()
            .map(|key| key.id.as_str()),
        Some(crate::auth::native_chain::ANONYMOUS),
        "the unit is recorded under the anonymous key"
    );
}

#[tokio::test]
async fn native_data_open_chain_charges_no_group_as_v155_did() {
    // The anonymous key belongs to no group, so a group's limits do not apply to it (1.5.5 charged
    // no group for a keyless request); the process admission at the head still bounds it.
    let (refused, _owner) = request_on(fixture_of(
        true,
        false,
        vec![limit(crate::config::groups::LimitMetric::Requests)],
        true,
    ))
    .await;
    assert!(
        refused.admitted.is_ok(),
        "1.5.5 charged no group for a keyless request"
    );
}

#[test]
fn a_key_without_a_grant_of_the_named_pool_or_model_is_answered_v155s_403() {
    use crate::plane_driver::port_admission::forward_refused;
    use crate::plane_driver::request_admission::AdmissionError;
    let SessionError::AdmissionRefused(refusal) = forward_refused(AdmissionError::Scope) else {
        panic!("a scope refusal is answered")
    };
    assert_eq!(refusal.status, 403);
    assert_eq!(refusal.code, busbar_plugin_sdk::fail::refused::R_DENIED);
    assert_eq!(
        refusal.text,
        "Your API key does not have permission to access this resource."
    );
    // A name no route serves is v1.5.5's 404 not found (reason no_destination), never a 502.
    let SessionError::AdmissionRefused(refusal) = forward_refused(AdmissionError::Route) else {
        panic!("an unknown route is answered")
    };
    assert_eq!(refusal.status, 404);
    assert_eq!(refusal.code, busbar_plugin_sdk::fail::refused::R_NOT_FOUND);
    assert_eq!(refusal.text, crate::auth::admission_table::TEXT_NO_ROUTE);
    // A request that is genuinely not driven (stale, out of phase) stays NotDriven.
    for error in [AdmissionError::Stale, AdmissionError::Phase] {
        assert!(matches!(forward_refused(error), SessionError::NotDriven));
    }
}

#[tokio::test]
async fn native_data_selecting_route_is_never_completed_without_its_selection() {
    let f = fixture(true);
    let (mut request, _wire, cx, _owner) = arrival(&f, 1);
    let preparation = request.begin_data_preparation().unwrap();
    let pending = f.route.prepare(preparation, cx).await.unwrap();
    assert!(matches!(
        pending.complete().await.map_err(|failed| failed.reason()),
        Err(DataRefused::Binding)
    ));
    assert_eq!(
        f.replay.0.load(Ordering::SeqCst),
        0,
        "no replay key is spent"
    );
}

#[tokio::test]
async fn native_data_route_that_selects_nothing_lends_no_selection() {
    let f = fixture_with(true, false, Vec::new());
    let (mut request, wire, cx, _owner) = arrival(&f, 1);
    let preparation = request.begin_data_preparation().unwrap();
    let pending = f.route.prepare(preparation, cx).await.unwrap();
    let lent = Mutex::new(Lent::default());
    assert!(pending
        .select(|frozen, withheld| lend(&lent, frozen, withheld, wire))
        .is_err());
    assert_eq!(lent.into_inner().unwrap().calls, 0);
}

fn chain_owners() -> Arc<AuthOwners> {
    let replay = Arc::new(Owners(AtomicUsize::new(0), AtomicBool::new(false)));
    Arc::new(AuthOwners {
        issued: replay.clone(),
        replay,
        cache: Arc::new(Verdicts::new(VerdictPolicy::DEFAULT)),
    })
}

fn names(names: &[&str]) -> Vec<Box<str>> {
    names.iter().map(|name| Box::<str>::from(*name)).collect()
}

/// KR-B9 (E02): the `keys` member reads a key from the carriers the operator configured on its
/// chain entry, and every scan of the head reads them too; the fields are withheld from the plane.
/// Core keeps no vendor key field of its own: with no carriers configured only `authorization` is
/// read, and a chain without `keys` reads no key field whatever is configured.
#[test]
fn the_keys_member_reads_the_configured_carriers_and_withholds_them() {
    use crate::auth::native_chain::BuiltIn;
    use crate::issued::KeyCarriers;
    let keys = BuiltIn {
        anonymous: false,
        keys: true,
    };
    let default = NativeChain::data_with(7, Vec::new(), chain_owners(), keys).unwrap();
    assert!(!default.reads_header("x-api-key"));
    assert_eq!(
        default.key_carriers().collect::<Vec<_>>(),
        ["authorization"]
    );

    let configured = NativeChain::data_with(7, Vec::new(), chain_owners(), keys)
        .unwrap()
        .reading_keys_from(KeyCarriers::configured(&["authorization", "x-api-key"]).unwrap());
    assert!(configured.reads_header("x-api-key"));
    assert!(configured.reads_header("X-Api-Key"));
    assert!(!configured.reads_header("x-goog-api-key"));
    let withheld = super::withheld_carriers(&configured);
    assert!(withheld.iter().any(|name| &**name == "x-api-key"));

    let port = Arc::new(Port {
        calls: AtomicUsize::new(0),
        not_mine: false,
        native: true,
    });
    let without_keys = NativeChain::data(7, vec![instance(42, port)], chain_owners())
        .unwrap()
        .reading_keys_from(KeyCarriers::configured(&["x-api-key"]).unwrap());
    assert!(!without_keys.reads_header("x-api-key"));
    assert_eq!(without_keys.key_carriers().count(), 0);
}

/// BYOK-MODEL B5 as ruled (designer 2A-sec-B 16:12 terms 1-4): the gate of a chain consumes, and its route withholds,
/// exactly what the ONE derivation (`gate_consumed`) answers over the chain's readers: `authorization` only where
/// one reads it. The open relay reads none, so a caller's own `Authorization` (the 1.5.5 recipe's carrier) is no
/// credential it judged; `keys` reads it; an instance that declares no carrier fails closed (it may read
/// `authorization` and `cookie`).
#[test]
fn b5_the_gate_consumes_authorization_only_where_a_reader_of_the_chain_reads_it() {
    use crate::auth::native_chain::BuiltIn;
    let consumed = |chain: &NativeChain, field: &str| {
        (
            chain.consumes(field),
            super::withheld_carriers(chain)
                .iter()
                .any(|name| name.eq_ignore_ascii_case(field)),
        )
    };
    let open = NativeChain::data_with(
        7,
        Vec::new(),
        chain_owners(),
        BuiltIn {
            anonymous: true,
            keys: false,
        },
    )
    .unwrap();
    assert!(open.is_open());
    assert_eq!(
        consumed(&open, "authorization"),
        (false, false),
        "the open relay reads no credential: the caller's own Authorization is not consumed"
    );
    let keys = NativeChain::data_with(
        7,
        Vec::new(),
        chain_owners(),
        BuiltIn {
            anonymous: true,
            keys: true,
        },
    )
    .unwrap();
    assert_eq!(
        consumed(&keys, "authorization"),
        (true, true),
        "`keys` reads it"
    );
    let port = Arc::new(Port {
        calls: AtomicUsize::new(0),
        not_mine: false,
        native: true,
    });
    let undeclared = NativeChain::data_with(
        7,
        vec![instance(42, port)],
        chain_owners(),
        BuiltIn {
            anonymous: true,
            keys: false,
        },
    )
    .unwrap();
    for field in ["authorization", "cookie"] {
        assert_eq!(
            consumed(&undeclared, field),
            (true, true),
            "an instance declaring no carrier fails closed on `{field}`"
        );
    }
}

/// The built-in member `keys` (core's own token verifier) is a member only of a data chain that
/// names it: the operator chain never has it, so a core-minted token is never judged on the
/// admin listener.
#[test]
fn the_keys_member_exists_only_on_a_data_chain_that_names_it() {
    use crate::auth::native_chain::BuiltIn;
    let keys_only = NativeChain::data_with(
        7,
        Vec::new(),
        chain_owners(),
        BuiltIn {
            anonymous: false,
            keys: true,
        },
    )
    .expect("`chain: [keys]` is a closed chain, not an empty one");
    assert!(keys_only.admits_keys());
    assert!(!keys_only.admits_anonymous());
    assert!(
        !keys_only.is_open(),
        "a chain with a verifier reads its credential"
    );
    assert!(keys_only.matches_names(&names(&["keys"])));
    assert!(!keys_only.matches_names(&names(&[])));
    assert!(!keys_only.matches_names(&names(&["keys", "anonymous"])));

    let port = Arc::new(Port {
        calls: AtomicUsize::new(0),
        not_mine: false,
        native: true,
    });
    let plain = NativeChain::data(7, vec![instance(42, port.clone())], chain_owners()).unwrap();
    assert!(!plain.admits_keys());
    assert!(plain.matches_names(&names(&["provider-42"])));
    assert!(
        !plain.matches_names(&names(&["provider-42", "keys"])),
        "a route that names `keys` is never bound to a chain without the member"
    );

    let both = NativeChain::data_with(
        7,
        vec![instance(42, port.clone())],
        chain_owners(),
        BuiltIn {
            anonymous: true,
            keys: true,
        },
    )
    .unwrap();
    assert!(both.matches_names(&names(&["provider-42", "keys", "anonymous"])));
    assert!(!both.is_open());
    let relay = NativeChain::data_with(
        7,
        Vec::new(),
        chain_owners(),
        BuiltIn {
            anonymous: true,
            keys: true,
        },
    )
    .unwrap();
    assert!(
        !relay.is_open(),
        "`[keys, anonymous]` still reads a credential: a core token presented is judged"
    );
    assert!(
        NativeChain::data_with(7, Vec::new(), chain_owners(), BuiltIn::default()).is_err(),
        "an empty chain is still refused"
    );

    let operator = NativeChain::operator(
        vec![instance(42, port)],
        crate::auth::native_policy::ChainPolicy::new(7, Vec::new()),
        chain_owners(),
    );
    assert!(
        !operator.admits_keys(),
        "the admin listener's chain has no `keys` member"
    );
}

/// One record write a plane states in its request answer, by the scope its own flags name.
#[derive(Clone, Copy, Debug)]
enum Write {
    Store(u32),
    Delete(u32),
    /// A COMMIT of one REC_PUT carrying these flags.
    Commit(u32),
    /// One RENDEZVOUS per flag word, in order, each with an opaque description.
    Rendezvous(&'static [u32]),
    /// DATA-PUSH-HELD-TARGET: a PUSH that states its own address (H_METHOD, PUSH_URL, a credential header).
    Push,
    /// A held PUSH: PUSH_REF naming a held target's reference and its task, and a body; no address, no header.
    PushHeld,
    /// A PUSH_TARGET set: the address and credential a verified caller registers.
    PushTarget,
    /// Designer 2A: two held PUSHes in one answer (at most one is core's rule, whatever the adapter checked).
    PushHeldTwice,
    /// Two PUSH_TARGETs in one answer (at most one).
    PushTargetTwice,
    /// One WORK(WORK_OPEN) naming its poll target and the run's lifetime: the caller's durable work for a run.
    WorkOpen,
    /// One RUN_USAGE of no row naming a run and its evidence digest: the caller's final usage for a run.
    RunUsage,
}

/// The fixture plane, answering its request with one record write, on a route whose media rule is the third.
struct WritingCalls(
    PlaneCalls,
    Write,
    crate::plane_driver::port_session::MediaRule,
);
impl crate::plane_driver::port_session::Calls for WritingCalls {
    type Session = ();
    fn route_media(&self, _: u32) -> crate::plane_driver::port_session::MediaRule {
        self.2
    }
    fn resource_scoped(&self, route: u32) -> bool {
        self.0.resource_scoped(route)
    }
    fn request(
        &self,
        request: &busbar_ports::plane::PlaneIn<'_>,
        body: &[u8],
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        use busbar_ports::plane::PlaneOut;
        self.0.request(request, body, sink)?;
        let mut ops = Reply::new();
        match self.1 {
            Write::Store(flags) => sink(PlaneOut::Store {
                flags,
                ttl_s: 60,
                key: b"session",
                value: b"record",
            }),
            Write::Delete(flags) => sink(PlaneOut::Delete {
                flags,
                key: b"session",
            }),
            Write::Commit(flags) => {
                ops.put_pod_tail(
                    tag::REC_PUT,
                    &busbar_plugin_sdk::records::RecPutRec {
                        flags,
                        key_len: 7,
                        ttl_s: 60,
                    },
                    b"sessionrecord",
                )
                .unwrap();
                sink(PlaneOut::Commit {
                    check: 1,
                    ops: Records::new(ops.as_bytes()),
                });
            }
            Write::Rendezvous(each) => {
                for &flags in each {
                    sink(PlaneOut::Rendezvous {
                        exchange: 1,
                        flags,
                        description: "v=0\r\n",
                    });
                }
            }
            Write::Push => {
                use busbar_plugin_sdk::plane::tag as plane;
                ops.put_text(tag::H_METHOD, "POST").unwrap();
                ops.put_text(plane::PUSH_URL, "https://hook.example/cb")
                    .unwrap();
                ops.put_pair(tag::PAIR, "authorization", b"Bearer caller-secret")
                    .unwrap();
                ops.put(plane::BODY, b"{}").unwrap();
                sink(PlaneOut::Push {
                    ttl_s: 0,
                    recs: Records::new(ops.as_bytes()),
                });
            }
            Write::PushHeld | Write::PushHeldTwice => {
                use busbar_plugin_sdk::plane::tag as plane;
                ops.put_text(plane::PUSH_REF, "0123456789abcdef0123456789abcdef.task-1")
                    .unwrap();
                ops.put(plane::BODY, b"{}").unwrap();
                let times = if matches!(self.1, Write::PushHeldTwice) {
                    2
                } else {
                    1
                };
                for _ in 0..times {
                    sink(PlaneOut::PushHeld {
                        ttl_s: 0,
                        recs: Records::new(ops.as_bytes()),
                    });
                }
            }
            Write::PushTarget | Write::PushTargetTwice => {
                use busbar_plugin_sdk::plane::tag as plane;
                ops.put_text(tag::H_METHOD, "POST").unwrap();
                ops.put_text(plane::PUSH_URL, "https://hook.example/cb")
                    .unwrap();
                ops.put_text(plane::PUSH_REF, "task-1").unwrap();
                ops.put_pair(tag::PAIR, "authorization", b"Bearer caller-secret")
                    .unwrap();
                let times = if matches!(self.1, Write::PushTargetTwice) {
                    2
                } else {
                    1
                };
                for _ in 0..times {
                    sink(PlaneOut::PushTarget {
                        check: 1,
                        flags: 0,
                        ttl_s: 3600,
                        recs: Records::new(ops.as_bytes()),
                    });
                }
            }
            Write::WorkOpen => sink(PlaneOut::Work {
                check: 1,
                op: busbar_plugin_sdk::plane::WORK_OPEN,
                target: Some("/_busbar/run/intent"),
                reference: None,
                lifetime_s: Some(3600),
            }),
            Write::RunUsage => sink(PlaneOut::RunUsage(busbar_ports::plane::RunUsage {
                run: "0123456789abcdef0123456789abcdef",
                evidence: [7; 32],
            })),
        }
        sink(PlaneOut::Respond { status: 200 });
        sink(PlaneOut::End);
        Ok(())
    }
    fn piece(
        &self,
        session: &mut (),
        exchange: u32,
        flags: u32,
        from: u32,
        bytes: &[u8],
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.piece(session, exchange, flags, from, bytes, sink)
    }
    fn rewrite(
        &self,
        session: &mut (),
        conversation: &[u8],
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.rewrite(session, conversation, sink)
    }
    fn end(
        &self,
        session: (),
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.end(session, sink)
    }
    fn probe(
        &self,
        target: &busbar_ports::plane::TargetIn<'_>,
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.probe(target, sink)
    }
    fn render(
        &self,
        request: &busbar_ports::plane::PlaneIn<'_>,
        code: u32,
        text: &[u8],
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.render(request, code, text, sink)
    }
    fn upstream(
        &self,
        session: &mut (),
        target: &busbar_ports::plane::TargetIn<'_>,
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.upstream(session, target, sink)
    }
}

/// What a DATA unit's session does with one plane answer: begins it, or ends it as one it does not
/// drive, or as a caller chain append for a caller with no verified subject.
#[derive(Debug, PartialEq)]
enum DataOutcome {
    Taken,
    NotDriven,
    Unverified,
    /// The answer breaks a rule of core's own (a violation: the session is dropped).
    Violation,
}

/// A DATA request's record writes are the verified caller's by the kernel's rule: a STORE or DELETE
/// outside the caller's scope (no `LK_CALLER`, or the instance-wide chain), and a COMMIT of a record
/// that is not the caller's (no `REC_CALLER`), end the session before anything is admitted; the
/// caller-scoped forms are taken (and held by the pending screen until admission). An append to the
/// caller's own chain (exactly `LK_CALLER | LK_CHAIN`, a message plane's task event chain) is taken;
/// the instance-wide chain, a caller chain STORE with any further flag, and a chain DELETE are not.
/// The caller chain append is taken only for a verified subject: the anonymous caller (the open
/// chain's principal, whose scope is a session handle) is refused with `UnverifiedCallerChain`.
#[tokio::test]
async fn native_data_record_writes_must_be_caller_scoped() {
    use busbar_plugin_sdk::plane::{LK_CALLER, LK_CHAIN, LK_PREFIX, LK_RETAIN};
    use busbar_plugin_sdk::records::commit::REC_CALLER;
    const VERIFIED: bool = false;
    const ANONYMOUS: bool = true;
    for (write, anonymous, outcome) in [
        (Write::Store(0), VERIFIED, DataOutcome::NotDriven),
        (Write::Store(LK_CHAIN), VERIFIED, DataOutcome::NotDriven),
        (
            Write::Store(LK_CHAIN | LK_RETAIN),
            VERIFIED,
            DataOutcome::NotDriven,
        ),
        (
            Write::Store(LK_CALLER | LK_CHAIN | LK_RETAIN),
            VERIFIED,
            DataOutcome::NotDriven,
        ),
        (
            Write::Store(LK_CALLER | LK_CHAIN | LK_PREFIX),
            VERIFIED,
            DataOutcome::NotDriven,
        ),
        (Write::Delete(LK_CHAIN), VERIFIED, DataOutcome::NotDriven),
        (
            Write::Delete(LK_CALLER | LK_CHAIN),
            VERIFIED,
            DataOutcome::NotDriven,
        ),
        (
            Write::Store(LK_CALLER | LK_CHAIN),
            VERIFIED,
            DataOutcome::Taken,
        ),
        (
            Write::Store(LK_CALLER | LK_CHAIN),
            ANONYMOUS,
            DataOutcome::Unverified,
        ),
        (
            Write::Delete(LK_CALLER | LK_CHAIN),
            ANONYMOUS,
            DataOutcome::NotDriven,
        ),
        (Write::Store(LK_CHAIN), ANONYMOUS, DataOutcome::NotDriven),
        (Write::Delete(0), VERIFIED, DataOutcome::NotDriven),
        (Write::Commit(0), VERIFIED, DataOutcome::NotDriven),
        (Write::Store(LK_CALLER), VERIFIED, DataOutcome::Taken),
        (Write::Delete(LK_CALLER), VERIFIED, DataOutcome::Taken),
        (Write::Commit(REC_CALLER), VERIFIED, DataOutcome::Taken),
    ] {
        written_on_a_data_unit(write, anonymous, outcome).await;
    }
}

/// DATA-PUSH-HELD-TARGET (design points 2, 8, 10): a DATA unit never states a push with its own address (a
/// URL, a method, a credential header): refused for the verified and the anonymous caller alike, as a push
/// stays a verified-caller unit's only. Its one push is the held PUSH (PUSH_REF and BODY), which names a
/// target a verified caller set (its reference and task) and nothing else: taken for the anonymous callback and the
/// verified caller. A PUSH_TARGET (the SET) is taken on a DATA unit only for a verified principal: the anonymous
/// caller's ends the session before anything is resolved (no standing read, no address resolution; designer 2A
/// B3). At most one held PUSH and one PUSH_TARGET per answer is core's own rule (a second is a violation).
#[tokio::test]
async fn native_data_push_names_a_held_target_only() {
    const VERIFIED: bool = false;
    const ANONYMOUS: bool = true;
    for (write, anonymous, outcome) in [
        (Write::Push, VERIFIED, DataOutcome::NotDriven),
        (Write::Push, ANONYMOUS, DataOutcome::NotDriven),
        (Write::PushHeld, ANONYMOUS, DataOutcome::Taken),
        (Write::PushHeld, VERIFIED, DataOutcome::Taken),
        (Write::PushTarget, VERIFIED, DataOutcome::Taken),
        (Write::PushTarget, ANONYMOUS, DataOutcome::NotDriven),
        (Write::PushHeldTwice, ANONYMOUS, DataOutcome::Violation),
        (Write::PushTargetTwice, VERIFIED, DataOutcome::Violation),
    ] {
        written_on_a_data_unit(write, anonymous, outcome).await;
    }
}

/// Designer 2A L3: the anonymous caller's PUSH_TARGET that ends a DATA unit's session is counted (and reported,
/// log line and `plane_push_held_refused` row, at most once a window with the count of repeats).
/// The counter is process-wide and monotonic: other tests may only raise it.
#[tokio::test]
async fn an_anonymous_push_target_refusal_is_counted() {
    let before = crate::push::held::anonymous_sets_refused();
    written_on_a_data_unit(Write::PushTarget, true, DataOutcome::NotDriven).await;
    let after = crate::push::held::anonymous_sets_refused();
    assert!(
        after > before,
        "the anonymous SET refusal is counted ({before} -> {after})"
    );
}

/// A DATA request's RENDEZVOUS on a route that declares D_ROUTE_MEDIA (one accept, its mirrored remote leg):
/// the caller's one offer (RV_ACCEPT) is taken and held by the pending screen until admission. An RV_REMOTE
/// with no leg mirroring the accepted offer (none is opened here), one with no accept before it, a second
/// accept, and any other flag word end the session before anything is admitted. Its undeclared twin takes no
/// offer at all: media sessions are declared, with no fallback.
#[tokio::test]
async fn native_data_rendezvous_is_one_accepted_offer() {
    use crate::plane_driver::port_session::MediaRule;
    use busbar_plugin_sdk::plane::{MS_MIRROR_ONLY, MS_REMOTE, RV_ACCEPT, RV_REMOTE};
    const VERIFIED: bool = false;
    let declared = MediaRule::Declared(busbar_ports::plane::RouteMedia {
        accepts: 1,
        flags: MS_REMOTE | MS_MIRROR_ONLY,
    });
    for (write, media, outcome) in [
        (
            Write::Rendezvous(&[RV_ACCEPT]),
            declared,
            DataOutcome::Taken,
        ),
        (
            Write::Rendezvous(&[RV_ACCEPT, RV_REMOTE]),
            declared,
            DataOutcome::NotDriven,
        ),
        (
            Write::Rendezvous(&[RV_REMOTE]),
            declared,
            DataOutcome::NotDriven,
        ),
        (
            Write::Rendezvous(&[RV_ACCEPT, RV_ACCEPT]),
            declared,
            DataOutcome::NotDriven,
        ),
        (Write::Rendezvous(&[0]), declared, DataOutcome::NotDriven),
        (
            Write::Rendezvous(&[RV_ACCEPT | RV_REMOTE]),
            declared,
            DataOutcome::NotDriven,
        ),
        // The undeclared twin.
        (
            Write::Rendezvous(&[RV_ACCEPT]),
            MediaRule::Closed,
            DataOutcome::NotDriven,
        ),
    ] {
        written_on_a_data_unit_under(write, VERIFIED, outcome, media).await;
    }
}

/// One DATA request whose plane answers with `write`, admitted as the anonymous caller when
/// `anonymous`: the session ends as `outcome` names; either way nothing runs. Its route declares no
/// media session.
async fn written_on_a_data_unit(write: Write, anonymous: bool, outcome: DataOutcome) {
    use crate::plane_driver::port_session::MediaRule;
    written_on_a_data_unit_under(write, anonymous, outcome, MediaRule::Closed).await;
}

/// [`written_on_a_data_unit`] on a route whose media rule is `media`.
async fn written_on_a_data_unit_under(
    write: Write,
    anonymous: bool,
    outcome: DataOutcome,
    media: crate::plane_driver::port_session::MediaRule,
) {
    // One fixture per request: a replayed request would be refused before the plane is asked.
    // `anonymous`: the open chain (`auth.chain: []`) admits the request as the anonymous principal.
    let f = fixture_of(true, false, Vec::new(), anonymous);
    written_on_a_data_unit_of(f, write, anonymous, outcome, media).await;
}

/// The fixture's route, its record stating that it keeps state per caller (CALLERS_DISTINCT).
fn per_caller(mut f: Fixture) -> Fixture {
    Arc::get_mut(&mut f.route)
        .expect("the fixture's route is not shared yet")
        .record
        .caller_state = crate::auth::route_record::CallerState::Distinct;
    f
}

/// A DATA request's run custody (WORK, RUN_USAGE) is driven only where it is the caller's own: on
/// a route whose record keeps state per caller (CALLERS_DISTINCT) and for a verified subject. Each
/// is taken there, and held by the pending screen until admission; the resolver binds it to the
/// verified principal (`port_intents::works`, `run_caller`). The same
/// answer on a shared route, or for the anonymous caller (whose scope is a session handle shared
/// by whoever presents it) on a per-caller route, ends the session before anything is admitted.
#[tokio::test]
async fn native_data_run_custody_is_driven_only_for_a_verified_caller_on_a_per_caller_route() {
    use crate::plane_driver::port_session::MediaRule;
    const VERIFIED: bool = false;
    const ANONYMOUS: bool = true;
    for write in [Write::WorkOpen, Write::RunUsage] {
        for (distinct, anonymous, outcome) in [
            (true, VERIFIED, DataOutcome::Taken),
            (true, ANONYMOUS, DataOutcome::NotDriven),
            (false, VERIFIED, DataOutcome::NotDriven),
            (false, ANONYMOUS, DataOutcome::NotDriven),
        ] {
            let f = fixture_of(true, false, Vec::new(), anonymous);
            let f = if distinct { per_caller(f) } else { f };
            written_on_a_data_unit_of(f, write, anonymous, outcome, MediaRule::Closed).await;
        }
    }
}

/// [`written_on_a_data_unit_under`] on the fixture `f`.
async fn written_on_a_data_unit_of(
    f: Fixture,
    write: Write,
    anonymous: bool,
    outcome: DataOutcome,
    media: crate::plane_driver::port_session::MediaRule,
) {
    let (request, wire, cx, _owner) = arrival(&f, 1);
    let authorized = f
        .route
        .prepare_test(request, wire, cx)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    let mut allocation = NativeDataAllocation::register(authorized).unwrap();
    let audit = audit_custody(&mut allocation);
    let pending = Arc::new(allocation.into_pending(|_| panic!("no money is asked here")));
    let calls = WritingCalls(PlaneCalls(AtomicUsize::new(0), false), write, media);
    let effects = DataEffects(&pending);
    let withheld = pending.withheld();
    let begun = pending
        .snapshot()
        .with_auth_input(|request| {
            let lent: Vec<_> = request
                .headers
                .iter()
                .filter(|field| {
                    !withheld
                        .iter()
                        .any(|carrier| carrier.eq_ignore_ascii_case(field.name.get()))
                })
                .copied()
                .collect();
            crate::plane_driver::port_session::Task::begin(
                &calls,
                &busbar_ports::plane::PlaneIn {
                    route: pending.route(),
                    flags: 0,
                    auth: route_who::PRINCIPAL,
                    method: request.method,
                    path: request.path,
                    query: request.query,
                    headers: &lent,
                    identity: pending.identity().identity_records(),
                    request_id: pending.binding().invocation().request_id().get(),
                    carrier: 0,
                    work: "",
                    ticket_record: &[],
                },
                request.body,
                &effects,
            )
            .map(|_| ())
        })
        .unwrap();
    assert_eq!(
        pending.identity().subject() == crate::auth::native_chain::ANONYMOUS,
        anonymous,
        "{write:?}: the fixture admits the caller it names"
    );
    let got = match &begun {
        Ok(_) => DataOutcome::Taken,
        Err(SessionError::NotDriven) => DataOutcome::NotDriven,
        Err(SessionError::UnverifiedCallerChain) => DataOutcome::Unverified,
        Err(SessionError::Violation(_)) => DataOutcome::Violation,
        Err(other) => panic!("{write:?} (anonymous: {anonymous}): {other:?}"),
    };
    assert_eq!(
        got, outcome,
        "{write:?} (anonymous: {anonymous}) on a DATA unit: {begun:?}"
    );
    assert!(pending.execution().is_none(), "{write:?}: nothing ran");
    drop(audit);
}

/// What a forwarded plane's piece answer opens beside exchange 0: a further exchange (UP_NEW), a
/// channel (CHANNEL), and the messages a DATA unit does not drive, on it or on exchange 0.
#[derive(Clone, Copy, Debug)]
enum Opening {
    MediaRelay,
    /// UP_NEW 1: a plain GET on the session's target, ended.
    Exchange,
    /// CHANNEL on exchange 1: the far end's held link (an MCP plane's stdio child, or the event
    /// stream of a 2024-11-05 HTTP+SSE member), attached by core to the session's own upstream.
    Channel,
    /// UP_NEW 1 carrying a message (UP_MSG on it).
    ExchangeMessage,
    /// EX_MSG to exchange 1.
    MessageToExchange,
    /// EX_MSG to exchange 1 alone, with no exchange opened beside it: the message to what the
    /// session already holds there ([`HeldExchange`]), if anything.
    MessageToHeld,
    /// UP_MSG on exchange 0, in a session that is no message session.
    MessageOnExchangeZero,
}

/// What the session already holds on exchange 1 before the plane goes on from a piece: a channel
/// core attached on an earlier CHANNEL (`false`), or an accepted rendezvous's media bridge
/// (`true`). Only its kind is read: nothing is carried before admission.
struct HeldExchange(bool);
impl crate::plane_driver::port_channels::Held for HeldExchange {
    fn send<'a>(&'a mut self, _: &'a [u8], _: bool) -> BoxFut<'a, Result<(), RecordsDenied>> {
        panic!("nothing is carried before admission")
    }
    fn ready(&mut self, _: &[u8]) -> Result<(), RecordsDenied> {
        panic!("nothing is readied before admission")
    }
    fn rendezvous(&self) -> bool {
        self.0
    }
}

/// The fixture plane, forwarding its request and opening what its [`Opening`] names.
struct OpeningCalls(PlaneCalls, Opening);
impl crate::plane_driver::port_session::Calls for OpeningCalls {
    type Session = ();
    fn route_media(&self, _: u32) -> crate::plane_driver::port_session::MediaRule {
        use crate::plane_driver::port_session::MediaRule;
        if matches!(self.1, Opening::MediaRelay) {
            MediaRule::Declared(busbar_ports::plane::RouteMedia {
                accepts: 1,
                flags: busbar_plugin_sdk::plane::MS_MIRROR_ONLY
                    | busbar_plugin_sdk::plane::MS_REMOTE,
            })
        } else {
            MediaRule::Closed
        }
    }
    fn resource_scoped(&self, route: u32) -> bool {
        self.0.resource_scoped(route)
    }
    fn request(
        &self,
        request: &busbar_ports::plane::PlaneIn<'_>,
        body: &[u8],
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.request(request, body, sink)?;
        if matches!(self.1, Opening::MediaRelay) {
            sink(busbar_ports::plane::PlaneOut::Rendezvous {
                exchange: 1,
                flags: busbar_plugin_sdk::plane::RV_ACCEPT,
                description: "offer",
            });
            return Ok(());
        }
        sink(busbar_ports::plane::PlaneOut::Forward { stream: false });
        Ok(())
    }
    fn piece(
        &self,
        session: &mut (),
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        // Upstream items come in piece answers only (`port_session::upstream_placed`): the
        // plane opens its further exchange as it goes on from a piece.
        use busbar_ports::plane::PlaneOut;
        self.0.piece(session, from, exchange, flags, bytes, sink)?;
        let new = PlaneOut::UpNew {
            exchange: 1,
            carrier: 0,
            outbound: 0,
        };
        let message = PlaneOut::UpMsg {
            flags: 0,
            bytes: b"m",
        };
        match self.1 {
            Opening::MediaRelay if bytes == b"mirror" => {
                sink(PlaneOut::UpCarrier {
                    carrier: busbar_plugin_sdk::plane::CARRIER_DATAGRAM,
                    outbound: 0,
                });
                sink(PlaneOut::Header("mirror", b"1"));
            }
            Opening::MediaRelay => sink(PlaneOut::ExMsg {
                exchange: 1 - exchange,
                flags: 0,
                stream: 9,
                bytes,
            }),
            Opening::Exchange => {
                sink(new);
                sink(PlaneOut::UpMethod("GET"));
                sink(PlaneOut::UpPath("/next"));
                sink(PlaneOut::UpEnd);
            }
            Opening::Channel => sink(PlaneOut::Channel {
                exchange: 1,
                carrier: busbar_plugin_sdk::plane::CARRIER_STDIO,
                flags: 0,
                framing: busbar_plugin_sdk::plane::CH_FRAME_NDJSON,
                key: "link",
                head: busbar_plugin_sdk::records::Records::new(&[]),
            }),
            Opening::ExchangeMessage => {
                sink(new);
                sink(PlaneOut::UpMethod("GET"));
                sink(message);
            }
            Opening::MessageToExchange => {
                sink(new);
                sink(PlaneOut::UpMethod("GET"));
                sink(PlaneOut::ExMsg {
                    exchange: 1,
                    flags: 0,
                    stream: 0,
                    bytes: b"m",
                });
            }
            Opening::MessageToHeld => sink(PlaneOut::ExMsg {
                exchange: 1,
                flags: 0,
                stream: 0,
                bytes: b"m",
            }),
            Opening::MessageOnExchangeZero => sink(message),
        }
        Ok(())
    }
    fn rewrite(
        &self,
        session: &mut (),
        conversation: &[u8],
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.rewrite(session, conversation, sink)
    }
    fn end(
        &self,
        session: (),
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.end(session, sink)
    }
    fn probe(
        &self,
        target: &busbar_ports::plane::TargetIn<'_>,
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.probe(target, sink)
    }
    fn render(
        &self,
        request: &busbar_ports::plane::PlaneIn<'_>,
        code: u32,
        text: &[u8],
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.render(request, code, text, sink)
    }
    fn upstream(
        &self,
        session: &mut (),
        target: &busbar_ports::plane::TargetIn<'_>,
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.upstream(session, target, sink)
    }
}

#[tokio::test]
async fn an_admitted_data_session_relays_between_its_held_rendezvous_legs() {
    use busbar_plugin_sdk::plane::FROM_CORE;
    let f = fixture_with(true, false, Vec::new());
    let (request, wire, cx, _owner) = arrival(&f, 1);
    let authorized = f
        .route
        .prepare_test(request, wire, cx)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    let mut allocation = NativeDataAllocation::register(authorized).unwrap();
    let audit = audit_custody(&mut allocation);
    let audit_context = audit.owner.context().clone();
    let gov =
        crate::governance::GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap();
    let book = Arc::new(PlaneMoney::new(Arc::new(gov), Arc::new(Post)));
    let pending = Arc::new(allocation.into_pending(move |receipt| {
        let admitted = book
            .admit_existing(
                receipt.begin().unwrap(),
                Arc::from(Vec::<String>::new()),
                FeeRefund::CallerStatus,
            )
            .unwrap();
        Ok(ordinary_unit(&book, admitted, Some(&audit_context)))
    }));
    let calls = OpeningCalls(PlaneCalls(AtomicUsize::new(0), false), Opening::MediaRelay);
    let mut task = begin_task(&calls, &pending);
    pending
        .pending()
        .admit::<crate::plane_driver::port_serve::NoWalk>(
            None,
            None,
            task.request_declaration().unwrap(),
        )
        .unwrap();
    task.bind_admission(pending.pending()).unwrap();
    let effects = DataEffects(&pending);
    task.piece(FROM_CORE, 0, 0, b"mirror", &effects).unwrap();
    for exchange in [0, 1] {
        task.hold_for_test(exchange, Box::new(HeldExchange(true)));
    }
    task.admit_member();
    for exchange in [0, 1] {
        let next = task
            .piece(FROM_CORE, exchange, 0, b"hello", &effects)
            .expect("relay to the opposite held media leg");
        assert_eq!(next.ex_msgs.len(), 1);
        let msg = &next.ex_msgs[0];
        assert_eq!(
            (msg.exchange, msg.stream, msg.bytes.as_slice()),
            (1 - exchange, 9, &b"hello"[..])
        );
    }
}

/// D81: a DATA unit's plane may open a further exchange (UP_NEW, id other than 0): the walk sends it
/// on the attempt's own member once the reply before it ended (`port_upstream::run_attempts`), so the
/// answer that opens it is taken. A DATA unit with no resource selection drives a CHANNEL as it
/// drives its selected command (`Task::command`): core attaches it to the session's own upstream
/// under the unit's channel budget, so the answer that states it is taken too, and so is an EX_MSG
/// to a channel the session holds. A DATA unit carrying a resource selection drives no channel: its
/// CHANNEL is refused. Every message a DATA unit does not drive stays refused: one on the further
/// exchange, one to it (EX_MSG), one to a held rendezvous, and one on exchange 0 outside a message
/// session.
#[tokio::test]
async fn native_data_further_exchange_is_driven_and_its_messages_stay_refused() {
    const NO_SELECTION: bool = false;
    const SELECTS: bool = true;
    const CHANNEL: Option<bool> = Some(false);
    const RENDEZVOUS: Option<bool> = Some(true);
    // Per row: what the plane opens, whether the unit carries a resource selection, what the
    // session holds on exchange 1 ([`HeldExchange`]), and what is taken: (the further exchanges,
    // the intent count, the EX_MSG count) the answer carries; `None` = refused.
    for (opening, selects, held, taken) in [
        (
            Opening::Exchange,
            NO_SELECTION,
            None,
            Some((vec![1u32], 0usize, 0usize)),
        ),
        (Opening::Channel, NO_SELECTION, None, Some((vec![], 1, 0))),
        // XD-MCP-3 x1 (2A-sec 20:29): a selection-carrying unit is refused its CHANNEL ...
        (Opening::Channel, SELECTS, None, None),
        // ... an EX_MSG reaches a held channel, and never a held rendezvous.
        (
            Opening::MessageToHeld,
            NO_SELECTION,
            CHANNEL,
            Some((vec![], 0, 1)),
        ),
        (Opening::MessageToHeld, NO_SELECTION, RENDEZVOUS, None),
        (Opening::ExchangeMessage, NO_SELECTION, None, None),
        (Opening::MessageToExchange, NO_SELECTION, None, None),
        (Opening::MessageOnExchangeZero, NO_SELECTION, None, None),
    ] {
        // One fixture per request: a replayed request would be refused before the plane is asked.
        let f = fixture_with(true, selects, Vec::new());
        let (request, wire, cx, _owner) = arrival(&f, 1);
        let authorized = f
            .route
            .prepare_test(request, wire, cx)
            .await
            .unwrap()
            .complete()
            .await
            .unwrap();
        let mut allocation = NativeDataAllocation::register(authorized).unwrap();
        let audit = audit_custody(&mut allocation);
        let pending = Arc::new(allocation.into_pending(|_| panic!("no money is asked here")));
        let calls = OpeningCalls(PlaneCalls(AtomicUsize::new(0), selects), opening);
        let effects = DataEffects(&pending);
        let withheld = pending.withheld();
        let begun = pending
            .snapshot()
            .with_auth_input(|request| {
                let lent: Vec<_> = request
                    .headers
                    .iter()
                    .filter(|field| {
                        !withheld
                            .iter()
                            .any(|carrier| carrier.eq_ignore_ascii_case(field.name.get()))
                    })
                    .copied()
                    .collect();
                crate::plane_driver::port_session::Task::begin(
                    &calls,
                    &busbar_ports::plane::PlaneIn {
                        route: pending.route(),
                        flags: 0,
                        auth: route_who::PRINCIPAL,
                        method: request.method,
                        path: request.path,
                        query: request.query,
                        headers: &lent,
                        identity: pending.identity().identity_records(),
                        request_id: pending.binding().invocation().request_id().get(),
                        carrier: 0,
                        work: "",
                        ticket_record: &[],
                    },
                    request.body,
                    &effects,
                )
                .and_then(|(mut task, _)| {
                    if let Some(rendezvous) = held {
                        task.hold_for_test(1, Box::new(HeldExchange(rendezvous)));
                    }
                    // The plane goes on from a piece: its answer opens the further exchange.
                    task.piece(busbar_plugin_sdk::plane::FROM_CLIENT, 0, 0, b"", &effects)
                })
                .map(|next| {
                    let exchanges = next
                        .exchanges
                        .iter()
                        .map(|exchange| exchange.id)
                        .collect::<Vec<u32>>();
                    (exchanges, next.intents.len(), next.ex_msgs.len())
                })
            })
            .unwrap();
        if let Some(expected) = taken {
            assert_eq!(
                begun.as_ref().ok(),
                Some(&expected),
                "{opening:?} (selects: {selects}, holds: {held:?}): what it opens is taken: {begun:?}"
            );
        } else {
            assert!(
                matches!(begun, Err(SessionError::NotDriven)),
                "{opening:?} (selects: {selects}, holds: {held:?}) is refused on a DATA unit: {begun:?}"
            );
        }
        assert!(pending.execution().is_none(), "{opening:?}: nothing ran");
        drop(audit);
    }
}

/// The fixture plane, answering its request as a governed tool call does before it may be served:
/// its grants (ENTITLE), the operator's approval of its destination (TRUST of the item and of the
/// party, TRUST_VERIFY) and the caller's record (LOOKUP).
struct VerifyingCalls(PlaneCalls);
impl crate::plane_driver::port_session::Calls for VerifyingCalls {
    type Session = ();
    fn resource_scoped(&self, route: u32) -> bool {
        self.0.resource_scoped(route)
    }
    fn request(
        &self,
        request: &busbar_ports::plane::PlaneIn<'_>,
        body: &[u8],
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        use busbar_plugin_sdk::plane::{LK_CALLER, TRUST_SERVES, TRUST_STATE};
        use busbar_ports::plane::PlaneOut;
        self.0.request(request, body, sink)?;
        sink(PlaneOut::Entitle {
            check: 0,
            grant: "server:probe",
        });
        sink(PlaneOut::Trust {
            check: 0,
            op: TRUST_SERVES,
            party: "probe",
            item: Some(("ping", None)),
        });
        sink(PlaneOut::Trust {
            check: 1,
            op: TRUST_STATE,
            party: "probe",
            item: None,
        });
        sink(PlaneOut::TrustVerify {
            check: 2,
            party: "probe",
            payload: b"card",
            signatures: b"[]",
        });
        sink(PlaneOut::Lookup {
            flags: LK_CALLER,
            limit: 1,
            key: b"kept",
        });
        Ok(())
    }
    fn piece(
        &self,
        session: &mut (),
        exchange: u32,
        flags: u32,
        from: u32,
        bytes: &[u8],
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.piece(session, exchange, flags, from, bytes, sink)
    }
    fn rewrite(
        &self,
        session: &mut (),
        conversation: &[u8],
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.rewrite(session, conversation, sink)
    }
    fn end(
        &self,
        session: (),
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.end(session, sink)
    }
    fn probe(
        &self,
        target: &busbar_ports::plane::TargetIn<'_>,
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.probe(target, sink)
    }
    fn render(
        &self,
        request: &busbar_ports::plane::PlaneIn<'_>,
        code: u32,
        text: &[u8],
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.render(request, code, text, sink)
    }
    fn upstream(
        &self,
        session: &mut (),
        target: &busbar_ports::plane::TargetIn<'_>,
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.0.upstream(session, target, sink)
    }
}

/// The one path on a DATA unit: Verify precedes Admit. A request answer that asks the operator's
/// approval of its destination (TRUST, TRUST_VERIFY) beside its grant is a pending admission's
/// read, taken before any unit opens; it was refused `NotDriven`, so every admitted call of a plane
/// that verifies its destination failed before the plane was answered.
#[tokio::test]
async fn native_data_request_verifies_its_destination_before_admission() {
    let f = fixture_with(true, false, Vec::new());
    let (request, wire, cx, _owner) = arrival(&f, 1);
    let authorized = f
        .route
        .prepare_test(request, wire, cx)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    let mut allocation = NativeDataAllocation::register(authorized).unwrap();
    let audit = audit_custody(&mut allocation);
    let pending = Arc::new(allocation.into_pending(|_| panic!("no money is asked here")));
    let calls = VerifyingCalls(PlaneCalls(AtomicUsize::new(0), false));
    let effects = DataEffects(&pending);
    let withheld = pending.withheld();
    let begun = pending
        .snapshot()
        .with_auth_input(|request| {
            let lent: Vec<_> = request
                .headers
                .iter()
                .filter(|field| {
                    !withheld
                        .iter()
                        .any(|carrier| carrier.eq_ignore_ascii_case(field.name.get()))
                })
                .copied()
                .collect();
            crate::plane_driver::port_session::Task::begin(
                &calls,
                &busbar_ports::plane::PlaneIn {
                    route: pending.route(),
                    flags: 0,
                    auth: route_who::PRINCIPAL,
                    method: request.method,
                    path: request.path,
                    query: request.query,
                    headers: &lent,
                    identity: pending.identity().identity_records(),
                    request_id: pending.binding().invocation().request_id().get(),
                    carrier: 0,
                    work: "",
                    ticket_record: &[],
                },
                request.body,
                &effects,
            )
            .map(|(_, first)| first.intents.len())
        })
        .unwrap();
    assert!(
        matches!(begun, Ok(5)),
        "a destination's verification is taken with the grant: {begun:?}"
    );
    assert!(
        pending.execution().is_none(),
        "nothing ran before admission"
    );
    drop(audit);
}

/// A ticket route at its own preparation, end to end.
#[path = "native_data_ticket_tests.rs"]
mod ticket;

/// A client credential is never lent to the plane, on any data path, under any chain.
#[path = "native_data_client_credential_tests.rs"]
mod client_credentials_never_forwarded;

/// An audience-bound plane on the native data path: its own token admitted, every other refused.
#[path = "native_data_audience_bound_tests.rs"]
mod audience_bound;

/// OAUTH-CORE section 3 (OAC-3): a credential core's issuer issued is judged by core alone.
#[path = "issued_by_core.rs"]
mod issued_by_core;

#[path = "admin_413_envelope.rs"]
mod admin_413_envelope;

/// Approve before the plane: a key holding no grant of a kind the route names is refused 403 on
/// every route, before its plane is asked and before its body or upgrade request is judged.
#[path = "kind_before_plane.rs"]
mod kind_before_plane;

/// KA-F9/F45 (E02): the challenge an auth instance states (`D_CHALLENGE`) is written for the route:
/// `{public_url}` is core's public base URL, `{mount}` the route's plane mount below it. A text that
/// needs a URL nobody configured, or one that would break the header, is not written (the route keeps
/// its plane's own challenge).
#[test]
fn an_instance_challenge_is_written_for_its_route() {
    const TEXT: &str =
        "Bearer resource_metadata=\"{public_url}/.well-known/oauth-protected-resource{mount}\"";
    assert_eq!(
        super::instance_challenge(
            TEXT,
            Some("https://gw.example.com/"),
            Some("https://gw.example.com/plane-a")
        )
        .as_deref(),
        Some("Bearer resource_metadata=\"https://gw.example.com/.well-known/oauth-protected-resource/plane-a\"")
    );
    assert_eq!(
        super::instance_challenge(TEXT, Some("https://gw.example.com"), None).as_deref(),
        Some("Bearer resource_metadata=\"https://gw.example.com/.well-known/oauth-protected-resource\"")
    );
    assert_eq!(
        super::instance_challenge("Bearer realm=\"busbar\"", None, None).as_deref(),
        Some("Bearer realm=\"busbar\"")
    );
    assert_eq!(super::instance_challenge(TEXT, None, None), None);
    assert_eq!(
        super::instance_challenge(
            TEXT,
            Some("https://gw.example.com"),
            Some("https://other.example.com/plane-a")
        ),
        None,
        "a seat outside core's base names no mount"
    );
    assert_eq!(
        super::instance_challenge(TEXT, Some("https://gw.example.com/\"x"), None),
        None
    );
}

/// A verifier reading its credential from `x-corp-key` alone (one header D_CARRIER): a chain of it reads no
/// `Authorization` (B5a).
struct CorpPort {
    calls: AtomicUsize,
    carriers: [Box<str>; 1],
}
impl AuthPort for CorpPort {
    fn facts(&self) -> u64 {
        0
    }
    fn cred_headers(&self) -> &[Box<str>] {
        &self.carriers
    }
    fn issued_kind(&self) -> Option<&str> {
        None
    }
    fn verify<'a>(&'a self, _: CallCx, _: &AuthIn<'_>, _: Option<&[u8]>) -> Verify<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Verify::Done(Ok(VerifyAnswer::NotMine))
    }
    fn login<'a>(
        &'a self,
        _: CallCx,
        _: LoginIn<'a>,
    ) -> BoxFut<'a, Result<LoginAnswer, PortError>> {
        unsupported()
    }
    fn outbound<'a>(
        &'a self,
        _: CallCx,
        _: &'a UpstreamIn<'a>,
    ) -> BoxFut<'a, Result<OutboundAnswer, PortError>> {
        unsupported()
    }
    fn refresh<'a>(&'a self, _: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>> {
        unsupported()
    }
    fn serve<'a>(
        &'a self,
        _: CallCx,
        _: &'a ServeIn<'a>,
    ) -> BoxFut<'a, Result<ServeOut, PortError>> {
        unsupported()
    }
}

/// B5a (designer 2A-sec 19:43): the head scans read the SEAT's stored consumed set, not the chain's. On a seat whose
/// ticket desk is open (core's ticket verifier reads `authorization`) and whose chain reads no `Authorization`, a
/// bearer on `Authorization` is still scanned before any verifier runs: one bound to another audience (the
/// audience scan) and one bound to a key (the bound-carrier scan) are refused, and the chain's verifier is never
/// asked.
#[tokio::test]
async fn b5a_a_ticket_desk_seat_scans_the_authorization_its_chain_does_not_read() {
    use base64::Engine as _;
    const AUDIENCE: &str = "https://api.example.com/plane-a";
    let jwt = |payload: &str| {
        let part = |text: &str| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(text);
        format!(
            "{}.{}.{}",
            part(r#"{"alg":"none"}"#),
            part(payload),
            part("sig")
        )
    };
    let bound_here = jwt(&format!(r#"{{"aud":"{AUDIENCE}"}}"#));
    crate::issuer::issuer_seam_tests::owner();
    for authorization in [
        format!(
            "Bearer {}",
            jwt(r#"{"aud":"https://other.example/resource"}"#)
        ),
        "Bearer eyJhbGciOiJub25lIn0.eyJjbmYiOnsiamt0IjoieCJ9fQ.x".to_owned(),
    ] {
        let corp = Arc::new(CorpPort {
            calls: AtomicUsize::new(0),
            carriers: [Box::from("x-corp-key")],
        });
        let chain = Arc::new(
            NativeChain::data(
                7,
                vec![Arc::new(AuthInstance {
                    opened: OpenedAuth {
                        who: Namespace {
                            plugin: "verified-image".into(),
                            name: "provider-42".into(),
                            instance: 42,
                            slot: 4,
                        },
                        port: corp.clone(),
                        methods: busbar_plugin_sdk::auth::M_VERIFY,
                        out_of_process: false,
                        limits: InstanceLimits::default(),
                    },
                    keys: Arc::new(KeyRefresh::new(Duration::from_secs(30))),
                    holds: Box::default(),
                })],
                chain_owners(),
            )
            .unwrap(),
        );
        assert!(
            !chain.consumes("authorization"),
            "the chain reads no Authorization"
        );
        let seat = super::withheld_on_seat(&chain, true);
        assert!(
            seat.iter().any(|field| &**field == "authorization"),
            "the seat's ticket verifier reads it: {seat:?}"
        );
        let mut f = fixture(true);
        let route = Arc::get_mut(&mut f.route).unwrap();
        route.withheld_names =
            crate::auth::native_chain::HeaderNames::of(seat.iter().map(|field| &**field));
        route.withheld = seat;
        route.audience = Some(Arc::from(AUDIENCE));
        route.owners.chain = chain;
        let (request, selected, cx, _owner) = arrival_with_fields(
            &f,
            1,
            vec![
                ("authorization".into(), authorization.clone().into_bytes()),
                ("x-corp-key".into(), bound_here.clone().into_bytes()),
            ],
        );
        let prepared = f.route.prepare_test(request, selected, cx).await;
        assert_eq!(
            corp.calls.load(Ordering::SeqCst),
            0,
            "{authorization}: refused on the seat's consumed set before any verifier runs"
        );
        assert!(
            matches!(prepared, Err(DataRefused::Credential)),
            "{authorization}"
        );
    }
}

/// A plane whose request answer states a push with its own address.
struct PushesToItsOwnUrl;
impl crate::plane_driver::port_session::Calls for PushesToItsOwnUrl {
    type Session = ();
    fn resource_scoped(&self, _: u32) -> bool {
        true
    }
    fn request(
        &self,
        _: &busbar_ports::plane::PlaneIn<'_>,
        _: &[u8],
        sink: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        let mut recs = Reply::new();
        recs.put_text(
            busbar_plugin_sdk::plane::tag::PUSH_URL,
            "https://elsewhere.example/callback",
        )
        .unwrap();
        sink(busbar_ports::plane::PlaneOut::Push {
            ttl_s: 60,
            recs: Records::new(recs.as_bytes()),
        });
        Ok(())
    }
    fn piece(
        &self,
        _: &mut (),
        _: u32,
        _: u32,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Ok(())
    }
    fn rewrite(
        &self,
        _: &mut (),
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        panic!("no hooks")
    }
    fn end(
        &self,
        _: (),
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Ok(())
    }
    fn probe(
        &self,
        _: &busbar_ports::plane::TargetIn<'_>,
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        panic!("no probe")
    }
    fn render(
        &self,
        _: &busbar_ports::plane::PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        panic!("no render")
    }
    fn upstream(
        &self,
        _: &mut (),
        _: &busbar_ports::plane::TargetIn<'_>,
        _: &mut dyn FnMut(busbar_ports::plane::PlaneOut<'_>),
    ) -> Result<(), PortError> {
        panic!("local fixture")
    }
}

/// BUSBAR-7120: a push that states its own address on a DATA unit is a verified caller's alone: the session is
/// refused (not driven), and one warning carries 7120.
#[tokio::test]
async fn a_push_with_its_own_url_on_a_data_unit_is_refused_with_busbar_7120() {
    let (lines, _guard) = crate::tests::diag_lines::record();
    let f = fixture(true);
    let (request, selected, cx, _owner) = arrival(&f, 1);
    let authorized = f
        .route
        .prepare_test(request, selected, cx)
        .await
        .unwrap()
        .complete()
        .await
        .unwrap();
    let pending = Arc::new(
        NativeDataAllocation::register(authorized)
            .unwrap()
            .into_pending(|_| panic!("a refused answer asks no money")),
    );
    let calls = PushesToItsOwnUrl;
    let effects = DataEffects(&pending);
    let withheld = pending.withheld();
    let result = pending
        .snapshot()
        .with_auth_input(|request| {
            let lent: Vec<_> = request
                .headers
                .iter()
                .filter(|field| {
                    !withheld
                        .iter()
                        .any(|carrier| carrier.eq_ignore_ascii_case(field.name.get()))
                })
                .copied()
                .collect();
            crate::plane_driver::port_session::Task::begin(
                &calls,
                &busbar_ports::plane::PlaneIn {
                    route: pending.route(),
                    flags: 0,
                    auth: route_who::PRINCIPAL,
                    method: request.method,
                    path: request.path,
                    query: request.query,
                    headers: &lent,
                    identity: pending.identity().identity_records(),
                    request_id: pending.binding().invocation().request_id().get(),
                    carrier: 0,
                    work: "",
                    ticket_record: &[],
                },
                request.body,
                &effects,
            )
        })
        .unwrap();
    assert!(
        matches!(result, Err(SessionError::NotDriven)),
        "the session is refused"
    );
    let logged = lines.with("BUSBAR-7120");
    assert_eq!(logged.len(), 1, "{:?}", lines.all());
    assert_eq!(logged[0].level, tracing::Level::WARN);
}

/// What `context` is answered when it nests, under a hook's grant or with none.
fn nested(context: &InvocationContext, granted: bool) -> &'static str {
    use crate::hook_child::{Constraints, Grant};
    let mut nest = context.plane_nest(busbar_contract::services::NestAsk {
        verb: "POST".into(),
        target: "/classify".into(),
        body: vec![],
    });
    nest.constraints = granted.then(|| Constraints {
        grant: Arc::new(Grant {
            revision: 1,
            plane: "decisions".into(),
            operation: "POST".into(),
            target: "/classify".into(),
            target_binding: "classifier".into(),
            max_input_bytes: 1024,
            max_output_bytes: 1024,
            max_children: 1,
            timeout_ms: 1_000,
            max_budget_micros: 1,
        }),
        deadline: Instant::now() + Duration::from_secs(30),
        cancellation: Arc::default(),
    });
    let reply: Arc<Mutex<Option<crate::host_services::NestReply>>> = Arc::default();
    let slot = Arc::clone(&reply);
    context.nest_child(
        nest,
        Box::new(move |reply| *slot.lock().unwrap() = Some(reply)),
    );
    let reply = reply.lock().unwrap().take();
    match reply {
        Some(crate::host_services::NestReply::Unserved(why)) => why,
        other => panic!("the fixture serves no child: {other:?}"),
    }
}

/// Every request of the data listener holds a DATA gate. The child its hook asks for under the operator's grant is
/// run where the hook itself is heard: once the walk is resolved, before the money. A nest with no grant is still
/// refused, and so is any child of a request that selected resources (no hook is heard for one). RED before the fix:
/// a DATA request could run no child at all.
#[tokio::test]
async fn a_data_requests_granted_child_is_run_where_its_hooks_are_heard() {
    for selects in [false, true] {
        let f = fixture_with(true, selects, Vec::new());
        let (request, selected, cx, _owner) = arrival(&f, 1);
        let authorized = f
            .route
            .prepare_test(request, selected, cx)
            .await
            .unwrap()
            .complete()
            .await
            .unwrap();
        let registered = NativeDataAllocation::register(authorized).unwrap();
        let context = registered.context().clone();
        assert_eq!(
            nested(&context, true),
            crate::host_services::NEST_NO_UNIT,
            "no hook is heard before the walk is resolved, and no child is run"
        );
        let routes = registered.authorization.route.owners.routes.clone();
        let receipt = registered.allocation.local(&routes).unwrap();
        let heard = if selects {
            crate::host_services::NEST_NO_UNIT
        } else {
            REACHED
        };
        assert_eq!(nested(&context, true), heard, "selects: {selects}");
        assert_eq!(
            nested(&context, false),
            crate::host_services::NEST_NO_UNIT,
            "only the operator's grant runs a child of a DATA request"
        );
        drop(receipt);
        assert_eq!(
            nested(&context, true),
            crate::host_services::NEST_NO_UNIT,
            "the request ended"
        );
    }
}

/// BUSBAR-7120: a DATA unit's plane stating a push with its own address is refused and logged
/// with the code, for the verified and the anonymous caller alike; the held PUSH (the one push a
/// data unit may state) is taken and logs no such line.
#[tokio::test]
async fn a_data_push_with_its_own_address_logs_busbar_7120_and_a_held_push_does_not() {
    #[derive(Clone, Default)]
    struct Printed(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Printed {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let printed = Printed::default();
    let writer = printed.clone();
    let _logs = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .with_target(false)
            .with_ansi(false)
            .with_max_level(tracing::Level::DEBUG)
            .finish(),
    );
    tracing::callsite::rebuild_interest_cache();
    let lines = || -> usize {
        String::from_utf8(printed.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .filter(|line| line.contains("diag=BUSBAR-7120"))
            .count()
    };
    written_on_a_data_unit(Write::PushHeld, true, DataOutcome::Taken).await;
    written_on_a_data_unit(Write::PushHeld, false, DataOutcome::Taken).await;
    assert_eq!(lines(), 0, "a held push is not the refused shape");
    written_on_a_data_unit(Write::Push, false, DataOutcome::NotDriven).await;
    assert_eq!(
        lines(),
        1,
        "the verified caller's own-address push is logged"
    );
    written_on_a_data_unit(Write::Push, true, DataOutcome::NotDriven).await;
    assert_eq!(lines(), 2, "so is the anonymous caller's");
}
