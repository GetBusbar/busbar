// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::*;
use busbar_contract::route::{METHOD_GET, METHOD_HEAD, METHOD_POST, PATH_EXACT};
use busbar_kernel::guest::{Line, LineAuth, Route};
use busbar_kernel::plane_driver::port_routes::Mounted;
use busbar_kernel::plane_driver::port_routes::PortRoutes;
use busbar_ports::plane::route_who::PRINCIPAL as AUTH_PRINCIPAL;

fn routes(entries: &[(u32, &str, u32)]) -> PortRoutes {
    PortRoutes {
        data: entries
            .iter()
            .map(|(route, pattern, methods)| Mounted {
                record: busbar_kernel::auth::route_record::RouteRecord::stated(
                    busbar_kernel::auth::route_record::RouteClass::Data,
                    busbar_kernel::auth::route_record::Who::PRINCIPAL,
                    busbar_kernel::auth::route_record::Scope::walk("pool"),
                    busbar_kernel::auth::route_record::Money::Unit,
                ),
                route: *route,
                methods: *methods,
                flags: 0,
                auth: AUTH_PRINCIPAL,
                effective: AUTH_PRINCIPAL,
                pattern: (*pattern).into(),
                resource_kinds: Default::default(),
                catalog: false,
            })
            .collect(),
        ..Default::default()
    }
}

#[test]
fn native_selection_uses_guest_precedence_and_the_data_mounts_verbs() {
    let generic = routes(&[(9, "/jobs/{id}", METHOD_GET)]);
    let exact = routes(&[(4, "/jobs/current", METHOD_GET), (5, "/head", METHOD_HEAD)]);
    let selected = NativeNests::seal(
        Vec::new(),
        &[("generic", &generic), ("exact", &exact)],
        |_, _| true,
    )
    .unwrap();
    assert_eq!(
        selected.selected("GET", "/jobs/current?cursor=2"),
        Some((1, 4))
    );
    assert_eq!(selected.selected("GET", "/jobs/other"), Some((0, 9)));
    assert_eq!(selected.selected("POST", "/jobs/current"), None);
    assert_eq!(selected.selected("HEAD", "/head"), None);
}

#[test]
fn equal_precedence_native_destinations_refuse_before_publication() {
    let one = routes(&[(1, "/jobs/{id}", METHOD_GET)]);
    let other = routes(&[(7, "/jobs/{name}", METHOD_GET)]);
    assert!(NativeNests::seal(Vec::new(), &[("one", &one), ("two", &other)], |_, _| true).is_err());
}

/// A port's own data line, as the native listener seals it into the generation's guest list.
fn port_line(instance: &str, rung: u32, path: &str) -> Line {
    Line {
        route: Route {
            methods: METHOD_POST,
            path_form: PATH_EXACT,
            path: path.into(),
            fields: Vec::new(),
            rung,
        },
        claimant: Claimant::Plane(instance.into()),
        auth: LineAuth::None,
        upgrade: None,
        offered: busbar_contract::route::AuthPoints::EMPTY,
    }
}

/// The native listener's guest list holds each served port route's own line; the generation's nest
/// table is built from that same list, so a port line is not a repeat of the nest's line for the same
/// route, and a port route the listener left unmounted (no line) is no nest destination.
#[test]
fn the_nest_table_is_built_over_a_guest_list_holding_the_ports_own_lines() {
    let llm = routes(&[
        (2, "/v1/chat/completions", METHOD_POST),
        (7, "/model/x", METHOD_POST),
    ]);
    let guests = vec![port_line("llm", 2, "/v1/chat/completions")];
    let nests = NativeNests::from_guests(&guests, &[("llm", &llm)]).unwrap();
    assert_eq!(nests.selected("POST", "/v1/chat/completions"), Some((0, 2)));
    assert_eq!(nests.selected("POST", "/model/x"), None);
    assert!(!nests.destinations.contains_key(&("llm".to_owned(), 7)));
}

#[test]
fn a_core_claim_cannot_fall_through_to_a_broader_native_destination() {
    let core = Line {
        route: Route {
            methods: METHOD_GET,
            path_form: PATH_EXACT,
            path: "/jobs/core".into(),
            fields: Vec::new(),
            rung: 0,
        },
        claimant: Claimant::Clean("core".into()),
        auth: LineAuth::None,
        upgrade: None,
        offered: busbar_contract::route::AuthPoints::EMPTY,
    };
    let native = routes(&[(1, "/jobs/{id}", METHOD_GET | METHOD_POST)]);
    let selected = NativeNests::seal(vec![core], &[("native", &native)], |_, _| true).unwrap();
    assert_eq!(selected.selected("GET", "/jobs/core"), None);
    assert_eq!(selected.selected("POST", "/jobs/core"), Some((0, 1)));
}

fn reply(bound: usize) -> Reply {
    Reply {
        state: Mutex::default(),
        bound,
        owner: None,
    }
}

#[test]
fn bounded_reply_preserves_status_fields_and_body_order() {
    let reply = reply(8);
    assert!(reply.items(vec![
        ToClient::Head {
            status: 201,
            fields: vec![(b"x".to_vec(), b"y".to_vec())]
        },
        ToClient::Body(bytes::Bytes::from_static(b"ab"))
    ]));
    assert!(reply.items(vec![
        ToClient::Msg {
            flags: 0,
            bytes: bytes::Bytes::from_static(b"cd"),
        },
        ToClient::End
    ]));
    assert_eq!(
        reply.answer(),
        NestReply::Answered {
            status: 201,
            fields: vec![(b"x".to_vec(), b"y".to_vec())],
            body: b"abcd".to_vec()
        }
    );
}

#[test]
fn reply_bound_covers_headers_and_body_and_cannot_recover_after_overflow() {
    let reply = reply(4);
    assert!(reply.items(vec![ToClient::Head {
        status: 200,
        fields: vec![(b"x".to_vec(), b"y".to_vec())]
    }]));
    assert!(!reply.items(vec![ToClient::Body(bytes::Bytes::from_static(b"abc"))]));
    assert!(!reply.items(vec![ToClient::End]));
    assert_eq!(reply.answer(), NestReply::Failed(NEST_UNREAD));
}

fn parent_key() -> Arc<VirtualKey> {
    Arc::new(VirtualKey {
        id: "nested-parent".into(),
        enabled: true,
        ..Default::default()
    })
}

fn nest_of(parent: &UnitRecord, principal: Option<Arc<VirtualKey>>) -> Nest {
    Nest {
        parent: 1,
        depth: parent.depth + 1,
        principal,
        ask: busbar_contract::services::NestAsk {
            verb: "POST".into(),
            target: "/call/local".into(),
            body: b"ping".to_vec(),
        },
        ancestry: Vec::new(),
        constraints: None,
    }
}

/// SECURITY (#105, Aikido 1074607025; v1.5.5 `nested_ordinary_child_never_spends_the_parent_key_on_a_protected_claim`):
/// an ordinary nested child presents no credential and is never authenticated as its keyed parent.
/// On a route that requires a principal it is refused 401 before the plane runs (so nothing is
/// charged); on an optional or public route it is served with no identity. No explicit delegation
/// exists for an ordinary child: the parent's key is only the money admission it spends.
#[tokio::test]
async fn nested_child_of_a_keyed_parent_is_refused_on_a_principal_route() {
    use busbar_kernel::plane_driver::port_auth::{admit, IssuedFor};
    use busbar_kernel::refusal::CoreRefusals;
    use busbar_plugin_sdk::fail::refused::R_AUTH_REQUIRED;
    use busbar_ports::plane::route_who::{OPTIONAL as AUTH_OPTIONAL, PUBLIC as AUTH_PUBLIC};
    let key = parent_key();
    let parent = UnitRecord {
        principal: Some(Arc::clone(&key)),
        depth: 0,
        delegate: None,
    };
    let (money, creds) =
        child_admission(&parent, &nest_of(&parent, Some(Arc::clone(&key)))).expect("admitted");
    assert!(
        Arc::ptr_eq(&money, &key),
        "the child spends its parent's admission"
    );
    assert!(creds.bearer.is_none(), "no credential is copied to a child");
    let refusals = CoreRefusals::new();
    let refused = admit(
        9,
        AUTH_PRINCIPAL,
        &creds,
        IssuedFor::nothing(),
        &refusals,
        "",
        1,
    )
    .await
    .expect_err("a principal route refuses a nested child on its parent's key");
    assert_eq!(refused.status, 401);
    assert_eq!(refused.code, R_AUTH_REQUIRED);
    for open in [AUTH_OPTIONAL, AUTH_PUBLIC] {
        let admitted = admit(9, open, &creds, IssuedFor::nothing(), &refusals, "", 1)
            .await
            .expect("an open route serves the child");
        assert!(
            admitted.identity.is_none(),
            "the child is handed no identity of its parent"
        );
    }
}

/// SECURITY (#105): a nest claiming a principal other than the very key its parent was admitted
/// under (a forged principal, even one naming the same id) is refused, as is one with none.
#[test]
fn nested_child_with_a_forged_principal_is_refused() {
    let key = parent_key();
    let parent = UnitRecord {
        principal: Some(Arc::clone(&key)),
        depth: 0,
        delegate: None,
    };
    for claimed in [Some(parent_key()), None] {
        assert_eq!(
            child_admission(&parent, &nest_of(&parent, claimed)).err(),
            Some(NEST_PARENT_GONE)
        );
    }
    let anonymous = UnitRecord {
        principal: None,
        depth: 0,
        delegate: None,
    };
    assert_eq!(
        child_admission(&anonymous, &nest_of(&anonymous, None)).err(),
        Some(PARENT_ADMISSION)
    );
}

#[test]
fn a_body_without_a_head_is_not_a_successful_reply() {
    let reply = reply(4);
    assert!(reply.items(vec![ToClient::Body(bytes::Bytes::from_static(b"abc"))]));
    assert_eq!(reply.answer(), NestReply::Failed(NEST_UNREAD));
}

/// The nest's own run ([`NativeNests::run`]) over one served seat whose plane notes, from inside
/// its `request` crossing, what the child's admitted request holds then (PROOF-093-F rows 397,
/// 398, 409, 410, 412). The seat's route is public, so the child reaches the plane whatever
/// identity it is served with; the money is a real governor's, read through `open_units`.
mod nest_custody {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use busbar_contract::kinds::codes::KindCode;
    use busbar_contract::services::Caller;
    use busbar_kernel::cost::CostBasis;
    use busbar_kernel::host_services::{
        NativeInvocationAdmission, NestDone, NestRoute, ServingGeneration,
    };
    use busbar_kernel::limits::process_admission::{
        AdmissionClass, ProcessAdmission, RequestLease,
    };
    use busbar_kernel::plane_driver::port::{PortDriver, PortSeat, Unit};
    use busbar_kernel::plane_driver::port_billing::Admit;
    use busbar_kernel::plane_driver::port_egress::{PortUpstream, SessionFacts};
    use busbar_kernel::plane_driver::port_intents::{IntentHost, Looked, Namespace};
    use busbar_kernel::plane_driver::port_serve::{Ran, SessionRun};
    use busbar_kernel::plane_driver::port_session::SessionError;
    use busbar_kernel::plane_driver::{CoreAudit, EndPost, PlaneMoney};
    use busbar_kernel::plugin_records::{CommitOp, CommitOutcome, RecordsDenied, Scope};
    use busbar_plugin_sdk::fail::FaultReason;
    use busbar_plugin_sdk::host_side::caller::BoxFut;
    use busbar_ports::plane::route_who::PUBLIC as AUTH_PUBLIC;
    use busbar_ports::plane::{
        PlaneIn, PlaneOut, PlanePort, PlaneSession, RouteInfo, TargetIn, UsageClass,
    };
    use busbar_ports::{CallCx, PortError};

    use crate::root::serve::{DispatchFrame, Served};

    const ROUTE: u32 = 1;
    const ASK: &[u8] = b"ping";

    fn refused() -> PortError {
        PortError::Refused {
            code: 1,
            text: "refused".into(),
            error: None,
        }
    }

    type OnEnter = Box<dyn FnOnce(&Arc<DispatchSnapshot>) + Send>;

    /// What the plane saw inside its `request` crossing: the body, the request's bytes in use,
    /// whether another Data request was refused then, and the frames retained then.
    type Entered = (Vec<u8>, (usize, usize), bool, usize);

    struct NestPlane {
        routes: [RouteInfo; 1],
        /// The usage classes the plane declares (its child units' classes).
        classes: Vec<UsageClass>,
        budget: Arc<ProcessAdmission>,
        /// Run first inside the crossing (the parent retiring while its child runs).
        on_enter: Mutex<Option<OnEnter>>,
        snapshot: Mutex<Option<std::sync::Weak<DispatchSnapshot>>>,
        entered: Mutex<Option<Entered>>,
        calls: AtomicUsize,
    }

    impl PlanePort for NestPlane {
        fn route_admission(&self, _: u32) -> Option<(u32, u32, u32, &str)> {
            use busbar_plugin_sdk::plane::{CALLERS_SHARED, MONEY_NONE, SCOPE_NONE};
            Some((SCOPE_NONE, MONEY_NONE, CALLERS_SHARED, ""))
        }
        fn routes(&self) -> &[RouteInfo] {
            &self.routes
        }
        fn protocols(&self) -> &[Box<str>] {
            &[]
        }
        fn usage_classes(&self) -> &[UsageClass] {
            &self.classes
        }
        fn usage_shared(&self) -> Arc<[UsageClass]> {
            Default::default()
        }
        fn facts(&self) -> u64 {
            0
        }
        fn tick_s(&self) -> Option<u64> {
            None
        }
        fn admin_openapi(&self) -> Option<&str> {
            None
        }
        fn charge(&self, _: FaultReason) {}
        fn request(
            &self,
            _: &PlaneIn<'_>,
            body: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<PlaneSession, PortError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            let snapshot = self
                .snapshot
                .lock()
                .unwrap()
                .as_ref()
                .and_then(std::sync::Weak::upgrade)
                .expect("the seat's snapshot is live while it serves");
            let on_enter = self.on_enter.lock().unwrap().take();
            if let Some(on_enter) = on_enter {
                on_enter(&snapshot);
            }
            let refused_more = self.budget.try_enter(AdmissionClass::Data).is_err();
            let frames = snapshot.frames.lock().unwrap().len();
            *self.entered.lock().unwrap() =
                Some((body.to_vec(), self.budget.used(), refused_more, frames));
            Err(refused())
        }
        fn upstream(
            &self,
            _: &mut PlaneSession,
            _: &TargetIn<'_>,
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn piece(
            &self,
            _: &mut PlaneSession,
            _: u32,
            _: u32,
            _: u32,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn rewrite(
            &self,
            _: &mut PlaneSession,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn end(&self, _: PlaneSession, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
            Err(refused())
        }
        fn render(
            &self,
            _: &PlaneIn<'_>,
            _: u32,
            _: &[u8],
            sink: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            sink(PlaneOut::Respond { status: 503 });
            sink(PlaneOut::End);
            Ok(())
        }
        fn probe(
            &self,
            _: &TargetIn<'_>,
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<PlaneSession, PortError> {
            Err(refused())
        }
        fn demux(
            &self,
            _: &str,
            _: &[u8],
            _: &mut dyn FnMut(PlaneOut<'_>),
        ) -> Result<(), PortError> {
            Err(refused())
        }
        fn admin<'a>(
            &'a self,
            _: CallCx,
            _: u32,
            _: &'a [u8],
        ) -> BoxFut<'a, Result<Vec<u8>, PortError>> {
            Box::pin(async { Err(refused()) })
        }
    }

    struct NoIntents;

    impl IntentHost for NoIntents {
        fn lookup<'a>(
            &'a self,
            _: Scope,
            _: u32,
            _: u32,
            _: &'a [u8],
            _: &'a mut Looked,
        ) -> BoxFut<'a, Result<(), RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
        fn store<'a>(
            &'a self,
            _: Scope,
            _: u32,
            _: u64,
            _: &'a [u8],
            _: &'a [u8],
        ) -> BoxFut<'a, Result<(), RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
        fn delete<'a>(&'a self, _: Scope, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
        fn commit<'a>(
            &'a self,
            _: Scope,
            _: &'a [CommitOp<'a>],
        ) -> BoxFut<'a, Result<CommitOutcome, RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
        fn push<'a>(&'a self, _: u64, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
            Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
        }
        fn signal(&self, _: &[u8], _: Option<[u8; 32]>) {}
    }

    struct Posted;

    impl EndPost for Posted {
        fn post(&self, _: &busbar_kernel::teller::UnitCtx, _: busbar_kernel::teller::Ended) {}
    }

    struct NoChildren;

    impl NestRoute for NoChildren {
        fn nest(&self, _: InvocationContext, _: Nest, _: NestDone) {
            panic!("the nest under test is run directly");
        }
    }

    /// Every audit record a nest wrote: (action, resource, outcome, principal).
    #[derive(Default)]
    struct Audited(Mutex<Vec<(String, String, &'static str, String)>>);

    impl busbar_kernel::plane_driver::AuditSink for Audited {
        fn record(&self, action: &str, resource: &str, outcome: &'static str, principal: &str) {
            self.0.lock().unwrap().push((
                action.to_owned(),
                resource.to_owned(),
                outcome,
                principal.to_owned(),
            ));
        }
    }

    struct Rig {
        budget: Arc<ProcessAdmission>,
        plane: Arc<NestPlane>,
        snapshot: Arc<DispatchSnapshot>,
        core: Arc<KernelServices>,
        caller: Caller,
        generation: Arc<ServingGeneration>,
        billing: PortBilling,
        money: Arc<PlaneMoney>,
        gov: Arc<busbar_kernel::governance::GovState>,
        cost: Arc<CostBasis>,
        audit: Arc<Audited>,
        _admission: NativeInvocationAdmission,
    }

    /// How a rig is built: the node its nests post to, its seat's walk (`None`: it forwards
    /// nothing), its one route's auth class, its money's cost model, the plane's usage classes and
    /// whether its seat is published with billing (`false`: its parents still open money on the
    /// rig's own book, but the serving snapshot carries none).
    struct Setup {
        node: Arc<crate::root::plane_node::Node>,
        upstream: Option<Arc<dyn PortUpstream>>,
        auth: u32,
        cost: Arc<CostBasis>,
        classes: Vec<UsageClass>,
        billed: bool,
    }

    impl Setup {
        fn walking(upstream: Option<Arc<dyn PortUpstream>>) -> Self {
            Self {
                node: crate::root::plane_node::node(),
                upstream,
                auth: AUTH_PUBLIC,
                cost: Arc::new(CostBasis::resolve_parts(None, 0, &Default::default())),
                classes: Vec::new(),
                billed: true,
            }
        }
    }

    /// The instant every rig unit arrives at.
    const ARRIVED: u64 = 1_700_000_000;

    /// A card pricing the member lane `m` at one micro per input or output unit, with a flat
    /// request fee of `fee_cents` and the key groups `groups`.
    fn priced(
        fee_cents: i64,
        groups: std::collections::BTreeMap<String, busbar_kernel::config::groups::GroupCfg>,
    ) -> Arc<CostBasis> {
        let rate = busbar_kernel::config::RateEntryCfg::of([
            (busbar_contract::test_units::UNIT_INPUT, 1000),
            (busbar_contract::test_units::UNIT_OUTPUT, 1000),
            (busbar_contract::test_units::UNIT_CACHE_READ, 0),
            (busbar_contract::test_units::UNIT_CACHE_WRITE, 1000),
        ]);
        let card = std::collections::BTreeMap::from([("m".to_string(), rate)]);
        Arc::new(CostBasis::resolve_parts(Some(&card), fee_cents, &groups))
    }

    /// The plane's usage classes `input` and `output` (indices 0 and 1).
    fn token_classes() -> Vec<UsageClass> {
        ["input", "output"]
            .into_iter()
            .map(|class| UsageClass {
                class: class.into(),
                expected_units: None,
            })
            .collect()
    }

    /// A parent in flight on the rig's seat: its unit record, its retained frame (the admitted
    /// request) and, when keyed, its open money unit.
    struct Parent {
        id: u64,
        context: InvocationContext,
        lease: RequestLease,
        _unit: Option<Unit>,
    }

    fn payer() -> Arc<VirtualKey> {
        Arc::new(VirtualKey {
            id: "nest-payer".into(),
            enabled: true,
            ..Default::default()
        })
    }

    fn nest(parent: u64, principal: Option<Arc<VirtualKey>>) -> Nest {
        Nest {
            parent,
            depth: 1,
            principal,
            ask: busbar_contract::services::NestAsk {
                verb: "POST".into(),
                target: "/call/local".into(),
                body: ASK.to_vec(),
            },
            ancestry: Vec::new(),
            constraints: None,
        }
    }

    async fn seat_rig() -> Rig {
        seat_rig_on(crate::root::plane_node::node()).await
    }

    /// The rig, its nests posting to `node`.
    async fn seat_rig_on(node: Arc<crate::root::plane_node::Node>) -> Rig {
        seat_rig_walking(node, None).await
    }

    /// The rig, its nests posting to `node`, its seat walking `upstream` (`None`: it forwards nothing).
    async fn seat_rig_walking(
        node: Arc<crate::root::plane_node::Node>,
        upstream: Option<Arc<dyn PortUpstream>>,
    ) -> Rig {
        seat_rig_set(Setup {
            node,
            ..Setup::walking(upstream)
        })
        .await
    }

    async fn seat_rig_set(setup: Setup) -> Rig {
        let Setup {
            node,
            upstream,
            auth,
            cost,
            classes,
            billed,
        } = setup;
        // Two requests at most, one of them Data (one Data place, the Operator reserve above it): a
        // second Data request is refused while one admitted request is held by anything.
        let budget = ProcessAdmission::with_limits(1, 32, 8);
        let plane = Arc::new(NestPlane {
            routes: [RouteInfo {
                route: ROUTE,
                methods: METHOD_POST,
                flags: 0,
                auth,
                pattern: "/call/local".into(),
                cred_header: None,
                resource_kinds: Default::default(),
            }],
            classes,
            budget: Arc::clone(&budget),
            on_enter: Mutex::new(None),
            snapshot: Mutex::new(None),
            entered: Mutex::new(None),
            calls: AtomicUsize::new(0),
        });
        let core = Arc::new(KernelServices::new());
        let caller = Caller::issue(
            &busbar_kernel::seal::acquire(),
            Arc::from("nest-seat"),
            KindCode::Plane,
        );
        let admission = core.admit_native_invocation(&caller).unwrap();
        let driver = Arc::new(
            PortDriver::new(
                Arc::clone(&plane) as Arc<dyn PlanePort>,
                Arc::clone(&core),
                caller.clone(),
                Arc::new(busbar_kernel::refusal::CoreRefusals::new()),
                &|_| None,
            )
            .unwrap(),
        );
        let seat = PortSeat {
            public_url: None,
            image: Arc::new(
                busbar_kernel::plane_driver::image_identity::PlaneImageIdentity::new(
                    "nest-seat".into(),
                    None,
                )
                .unwrap(),
            ),
            instance: "seat".into(),
            lane: PortSeat::instance_lane("seat"),
            request_routes: Arc::new(
                busbar_kernel::plane_driver::request_admission::RequestRoutes::new(
                    "seat", None, None, None,
                )
                .unwrap(),
            ),
            channel_budget: busbar_kernel::channels::budget::ChannelBudget::new().instance(),
            driver,
            audience: None,
            intents: Arc::new(NoIntents),
            who: Namespace {
                plugin: Arc::from("nest-seat"),
                name: Arc::from("seat"),
                instance: 1,
                slot: 1,
            },
            upstream,
            carrier: None,
        };
        let gov = Arc::new(
            busbar_kernel::governance::GovState::new_with_core(
                crate::root::real_store::core().await,
                None,
                None,
            )
            .await
            .expect("governance builds"),
        );
        let money = Arc::new(PlaneMoney::new(Arc::clone(&gov), Arc::new(Posted)));
        let billing = PortBilling::new(
            Arc::clone(&money),
            Arc::clone(&gov),
            Arc::new(busbar_kernel::door::UnitKeyMint::default()),
            Arc::new(CoreAudit),
        );
        let snapshot = Arc::new(DispatchSnapshot {
            served: Served {
                ports: vec![seat],
                billing: billed.then(|| billing.clone()),
                ..Default::default()
            },
            post: Arc::new(crate::root::plane_node::NodeEndPost::new(node)),
            guests: Default::default(),
            listings: Default::default(),
            frames: Mutex::default(),
        });
        *plane.snapshot.lock().unwrap() = Some(Arc::downgrade(&snapshot));
        let generation =
            Arc::new(ServingGeneration::try_new(Arc::clone(&core), Arc::new(NoChildren)).unwrap());
        Rig {
            budget,
            plane,
            snapshot,
            core,
            caller,
            generation,
            billing,
            money,
            gov,
            cost,
            audit: Arc::default(),
            _admission: admission,
        }
    }

    impl Rig {
        /// A parent admitted on `key` (`None`: anonymous, with no money unit), registered under
        /// the seat's own owner, its frame retaining its admitted request.
        fn parent(&self, key: Option<&Arc<VirtualKey>>) -> Parent {
            let unit = key.map(|key| {
                self.billing
                    .open(self.admit(key))
                    .expect("the keyed parent opens its unit")
            });
            self.registered(key, unit)
        }

        /// An ordinary admission of `key` on the seat, at the rig's cost, in the parent's window.
        fn admit(&self, key: &Arc<VirtualKey>) -> Admit {
            Admit {
                lane: PortSeat::instance_lane("seat"),
                fee_units: busbar_kernel::auth::route_record::FeeUnits::NONE,
                classes: Arc::from(Vec::<String>::new()),
                key: Arc::clone(key),
                cost: Arc::clone(&self.cost),
                arrived: ARRIVED,
            }
        }

        /// A parent on `key` registered as [`Self::parent`] does, its money unit `unit` (`None`
        /// for a keyed parent: it holds no money admission at all, it is unpriced).
        fn registered(&self, key: Option<&Arc<VirtualKey>>, unit: Option<Unit>) -> Parent {
            let id = unit.as_ref().map_or(1, |unit| unit.ctx.key.get());
            self.core.units().admitted_for(
                id,
                &self.caller,
                UnitRecord {
                    principal: key.cloned(),
                    depth: 0,
                    delegate: None,
                },
            );
            let lease = self.budget.try_enter(AdmissionClass::Data).unwrap();
            self.snapshot.frames.lock().unwrap().insert(
                id,
                DispatchFrame {
                    request: lease.clone(),
                },
            );
            let context =
                InvocationContext::new(Arc::clone(&self.generation), self.caller.clone(), id)
                    .unwrap();
            Parent {
                id,
                context,
                lease,
                _unit: unit,
            }
        }

        async fn run(&self, parent: &Parent, principal: Option<Arc<VirtualKey>>) -> NestReply {
            self.run_nest(parent, &nest(parent.id, principal)).await
        }

        /// [`NativeNests::run`] of `child` under `parent`, its audit records kept by the rig.
        async fn run_nest(&self, parent: &Parent, child: &Nest) -> NestReply {
            NativeNests::run(
                Arc::clone(&self.snapshot),
                &parent.context,
                child,
                0,
                ROUTE,
                &*self.audit,
            )
            .await
        }

        /// A live child of `parent`, as the nest's run opens one: a money unit on the parent's
        /// admission, a unit record one level deeper on the same key, its retained frame on the
        /// parent's admitted request, and its own invocation context to nest from.
        fn child_of(&self, parent: &Parent, key: &Arc<VirtualKey>) -> Parent {
            let unit = self
                .billing
                .child(
                    UnitKey::new(parent.id),
                    key,
                    &PortSeat::instance_lane("seat"),
                    Arc::from(Vec::<String>::new()),
                )
                .expect("the child opens on its parent's admission");
            let id = unit.ctx.key.get();
            self.core.units().admitted_for(
                id,
                &self.caller,
                UnitRecord {
                    principal: Some(Arc::clone(key)),
                    depth: 1,
                    delegate: None,
                },
            );
            self.snapshot.frames.lock().unwrap().insert(
                id,
                DispatchFrame {
                    request: parent.lease.clone(),
                },
            );
            let context =
                InvocationContext::new(Arc::clone(&self.generation), self.caller.clone(), id)
                    .unwrap();
            Parent {
                id,
                context,
                lease: parent.lease.clone(),
                _unit: Some(unit),
            }
        }

        /// One ordinary request of `key` spends its group's whole budget (one flat fee on the core
        /// lane), after which a new request of that key is refused on budget.
        fn spend_budget(&self, key: &Arc<VirtualKey>) {
            assert!(
                self.gov.try_admit(&self.cost, key, "", ARRIVED).is_ok(),
                "the budget covers exactly one flat fee"
            );
            assert!(
                self.billing.open(self.admit(key)).is_err(),
                "precondition: the group's budget is spent"
            );
        }

        /// The key's whole-window spend (cents) and request count, as the ledger derives them.
        async fn ledger(&self, key: &VirtualKey) -> (i64, u64) {
            let usage = self
                .gov
                .derived_bucket_usage_async(
                    &self.cost,
                    &key.id,
                    busbar_kernel::governance::WINDOW_TOTAL,
                    true,
                    ARRIVED,
                )
                .await
                .expect("the ledger reads");
            (usage.spend_cents, usage.requests)
        }

        fn frames(&self) -> Vec<u64> {
            let mut ids: Vec<u64> = self
                .snapshot
                .frames
                .lock()
                .unwrap()
                .keys()
                .copied()
                .collect();
            ids.sort();
            ids
        }

        /// The refused nest ran nothing, opened no money, reserved no input and retained no frame.
        fn nothing_ran_or_charged(&self, open: usize, frames: &[u64], case: &str) {
            assert_eq!(
                self.plane.calls.load(Ordering::SeqCst),
                0,
                "{case}: the plane ran"
            );
            assert_eq!(
                self.money.open_units(),
                open,
                "{case}: the child opened money"
            );
            assert_eq!(
                self.budget.used(),
                (0, 0),
                "{case}: the child reserved input"
            );
            assert_eq!(self.frames(), frames, "{case}: the child retained a frame");
        }
    }

    /// v1.6 `an_admitted_session_exposes_its_parent_frame_until_cleanup` (PROOF-093-F row 397,
    /// flipped to owed by P094): a child is served from its parent's retained frame only while the
    /// parent is in flight. A nest whose parent has no unit record, or no retained frame, answers
    /// NEST_PARENT_GONE, runs nothing and charges nothing; with both, the child is served on the
    /// parent's admitted request.
    #[tokio::test]
    async fn an_admitted_session_exposes_its_parent_frame_until_cleanup() {
        let key = payer();

        let rig = seat_rig().await;
        let parent = rig.parent(Some(&key));
        rig.core.units().ended(parent.id);
        assert_eq!(
            rig.run(&parent, Some(Arc::clone(&key))).await,
            NestReply::Unserved(NEST_PARENT_GONE)
        );
        rig.nothing_ran_or_charged(1, &[parent.id], "no unit record");

        let rig = seat_rig().await;
        let parent = rig.parent(Some(&key));
        rig.snapshot.frames.lock().unwrap().remove(&parent.id);
        assert_eq!(
            rig.run(&parent, Some(Arc::clone(&key))).await,
            NestReply::Unserved(NEST_PARENT_GONE)
        );
        rig.nothing_ran_or_charged(1, &[], "no retained frame");

        let rig = seat_rig().await;
        let parent = rig.parent(Some(&key));
        let served = rig.run(&parent, Some(Arc::clone(&key))).await;
        assert_ne!(served, NestReply::Unserved(NEST_PARENT_GONE));
        assert_eq!(rig.plane.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            *rig.plane.entered.lock().unwrap(),
            Some((ASK.to_vec(), (ASK.len(), ASK.len()), true, 2)),
            "the child ran on its parent's admitted request, its frame beside the parent's"
        );
        assert_eq!(
            rig.frames(),
            [parent.id],
            "the ended child's frame is cleaned up"
        );
        assert_eq!(
            rig.money.open_units(),
            1,
            "the ended child's unit is settled"
        );
        assert_eq!(rig.budget.used(), (0, 0));
    }

    /// SECURITY (v1.6 `nested_anonymous_admission_matches_the_arrival_rule`, PROOF-093-F row
    /// 398): a parent admitted with no principal can never nest. Its nest is refused
    /// PARENT_ADMISSION before anything runs, and nothing is charged.
    #[tokio::test]
    async fn nested_anonymous_admission_matches_the_arrival_rule() {
        let rig = seat_rig().await;
        let parent = rig.parent(None);
        assert_eq!(
            rig.run(&parent, None).await,
            NestReply::Unserved(PARENT_ADMISSION)
        );
        rig.nothing_ran_or_charged(0, &[parent.id], "anonymous parent");
    }

    /// MONEY (v1.5.5 `a_full_journal_lane_refuses_a_new_unit_with_the_reason`, PROOF-093-F row 443, LEDGER
    /// M-12): while the node's journal custody is full, a new native unit (a keyed parent's child) is refused at
    /// the money gate before anything runs: the plane is never driven, no money unit, input or frame is held for
    /// it, the node holds nothing open, and the node states why: its journal custody buffer is full. The
    /// originals the journal accepted stay retained.
    #[tokio::test]
    async fn a_full_journal_lane_refuses_a_new_unit_with_the_reason() {
        use busbar_kernel::persistence::journal::{BufferBudget, RuntimeJournal};
        use busbar_kernel_wal::{Entry, RecordClass};

        // money_gate_tests' custody: three records fill it; the book's history is not what is full.
        const CUSTODY: BufferBudget = BufferBudget {
            records: 3,
            bytes: 1024 * 1024,
        };
        const HISTORY: BufferBudget = BufferBudget {
            records: 64,
            bytes: 1024 * 1024,
        };
        let journal = RuntimeJournal::open(
            crate::root::real_store::core().await,
            busbar_kernel::door::op_id().counter(),
            CUSTODY,
        )
        .await
        .expect("the native journal opens");
        let book = crate::root::durability::node_book(journal.clone(), HISTORY)
            .await
            .expect("the native node book opens")
            .durability;
        let node = Arc::new(crate::root::plane_node::Node::new());
        node.bind_book(book);
        for index in 0..3 {
            journal
                .stage_run(&[Entry::new(RecordClass::Load, vec![index])])
                .expect("an original fits the custody");
        }
        assert!(
            journal
                .stage_run(&[Entry::new(RecordClass::Load, Vec::new())])
                .is_err(),
            "full custody refuses more originals"
        );
        let held = journal.pending_records();

        let key = payer();
        let rig = seat_rig_on(Arc::clone(&node)).await;
        let parent = rig.parent(Some(&key));
        assert_eq!(
            rig.run(&parent, Some(Arc::clone(&key))).await,
            NestReply::Unserved(MONEY_UNRECORDABLE),
            "the node refuses the new unit"
        );
        rig.nothing_ran_or_charged(1, &[parent.id], "full journal custody");
        assert_eq!(
            rig.snapshot.post.open_units(),
            0,
            "nothing is held open for it"
        );
        assert_eq!(node.native_pending(), 0, "the node retains no unit");
        assert_eq!(node.money_refusals(), 1, "the refused open is counted once");
        let refusal = node
            .money_gate(tokio::time::Instant::now())
            .expect_err("the node states why it refuses");
        assert_eq!(refusal.status, 503);
        assert!(
            refusal.text.contains("journal custody buffer is full"),
            "the reason identifies the full native journal custody: {}",
            refusal.text
        );
        assert_eq!(
            journal.pending_records(),
            held,
            "the accepted originals remain retained"
        );
    }

    /// SECURITY, LEDGER S-R11 (cut-root/TESTS.tsv:283; the v1.5.5 case drove the deleted DoorSteps): a
    /// child carrying a host grant bound to one target of a pooled route, on a seat whose walk
    /// cannot be confined to that target (it forwards nothing: no `PortUpstream`), walks nothing: a
    /// grant bound to a pool member and one bound outside the pool are both refused
    /// CONSTRAINTS_UNAVAILABLE before any plane call, money unit, input reservation or frame opens. The
    /// same parent's child without a grant is served, so the grant alone is what refuses. The confined
    /// walk itself: `child_grant_on_a_pooled_target_reaches_exactly_that_member_and_is_billed_once`.
    #[tokio::test]
    async fn child_grant_on_a_pooled_llm_target_walks_only_the_target() {
        use busbar_kernel::hook_child::{Cancellation, Constraints, Grant};
        let key = payer();
        for binding in ["m-example", "m-other"] {
            let rig = seat_rig().await;
            let parent = rig.parent(Some(&key));
            let mut child = nest(parent.id, Some(Arc::clone(&key)));
            child.constraints = Some(Constraints {
                grant: Arc::new(Grant {
                    revision: 1,
                    plane: "seat".to_string(),
                    operation: "POST".to_string(),
                    target: "/call/local".to_string(),
                    target_binding: binding.to_string(),
                    max_input_bytes: 1024,
                    max_output_bytes: 1024,
                    max_children: 1,
                    timeout_ms: 1_000,
                    max_budget_micros: 1_000_000,
                }),
                deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
                cancellation: Arc::new(Cancellation::default()),
            });
            assert_eq!(
                child.constraints.as_ref().map(|c| c.grant.validate()),
                Some(Ok(())),
                "{binding}: the grant itself is well formed"
            );
            assert_eq!(
                rig.run_nest(&parent, &child).await,
                NestReply::Unserved(CONSTRAINTS_UNAVAILABLE),
                "{binding}: a granted child is never served unconstrained"
            );
            rig.nothing_ran_or_charged(1, &[parent.id], binding);
        }

        let rig = seat_rig().await;
        let parent = rig.parent(Some(&key));
        assert_ne!(
            rig.run(&parent, Some(Arc::clone(&key))).await,
            NestReply::Unserved(CONSTRAINTS_UNAVAILABLE)
        );
        assert_eq!(
            rig.plane.calls.load(Ordering::SeqCst),
            1,
            "the same parent's child without a grant reaches its plane"
        );
    }

    /// One walk as [`Pooled`] noted it: the member it was confined to (`None`: the whole pool), the money
    /// units open then, and whether the walked unit's spend was capped already.
    type PoolWalk = (Option<String>, usize, bool);

    /// A pooled walk over the operator member names `members`: it reaches exactly them
    /// ([`PortUpstream::reaches_member`]). Every walk, bound or not, notes what [`PoolWalk`] says and runs
    /// the session with no member.
    struct Pooled {
        members: &'static [&'static str],
        money: std::sync::OnceLock<Arc<PlaneMoney>>,
        walks: Mutex<Vec<PoolWalk>>,
        credential_denials: AtomicUsize,
    }

    impl Pooled {
        fn new(members: &'static [&'static str]) -> Arc<Self> {
            Arc::new(Self {
                members,
                money: std::sync::OnceLock::new(),
                walks: Mutex::new(Vec::new()),
                credential_denials: AtomicUsize::new(0),
            })
        }

        async fn serve(&self, run: SessionRun<'_>) -> Result<Ran, SessionError> {
            if run.body == b"credential" {
                use busbar_kernel::plane_driver::port_intents::{Intent, Lent};
                use busbar_plugin_sdk::need::{credential, need_status};
                use busbar_plugin_sdk::plane::{self, tag};
                use busbar_plugin_sdk::records::Records;
                let mut lent = Lent::default();
                let intent = Intent::Credential {
                    check: 7,
                    flags: credential::MINT,
                    argument: lent.put(br#"{"scopes":{"entry":["read"]},"ttl_secs":60}"#),
                };
                let pieces = run
                    .resolver
                    .resolve(
                        &[intent],
                        &lent,
                        &mut Default::default(),
                        &mut Default::default(),
                    )
                    .await
                    .0;
                assert_eq!(pieces.len(), 1);
                assert_eq!(
                    (pieces[0].exchange, pieces[0].flags),
                    (0, plane::P_CREDENTIAL)
                );
                let mut records = Records::new(pieces[0].bytes.as_bytes());
                let rec = records.next().unwrap().unwrap();
                assert_eq!(rec.tag, tag::CREDENTIAL_ANS);
                let (answer, tail) = rec.pod_tail::<plane::CredentialAns>().unwrap();
                assert_eq!(
                    (answer.check, answer.status, answer.exp),
                    (7, need_status::DENIED, 0)
                );
                assert!(tail.is_empty() && records.next().is_none());
                self.credential_denials.fetch_add(1, Ordering::SeqCst);
            }
            run.alone().await
        }

        fn note(&self, member: Option<&str>, unit: UnitKey) {
            let money = self.money.get().expect("the rig's money is bound");
            // A unit whose spend is capped already refuses a second cap (`limit_unit_spend`).
            let capped = money.limit_unit_spend(unit, 1).is_err();
            self.walks.lock().unwrap().push((
                member.map(str::to_owned),
                money.open_units(),
                capped,
            ));
        }
    }

    impl PortUpstream for Pooled {
        fn reaches_member(&self, member: &str) -> bool {
            self.members.contains(&member)
        }
        fn bound_lane(&self, member: &str) -> Option<Arc<str>> {
            self.reaches_member(member)
                .then(|| Arc::from(format!("seat\u{1f}{member}")))
        }
        fn walk<'a>(
            &'a self,
            facts: SessionFacts,
            run: SessionRun<'a>,
        ) -> BoxFut<'a, Result<Ran, SessionError>> {
            self.note(None, facts.unit);
            Box::pin(self.serve(run))
        }
        fn bound_walk<'a>(
            &'a self,
            member: &'a str,
            facts: SessionFacts,
            run: SessionRun<'a>,
        ) -> BoxFut<'a, Result<Ran, SessionError>> {
            self.note(Some(member), facts.unit);
            Box::pin(self.serve(run))
        }
    }

    #[tokio::test]
    async fn a_nested_child_cannot_mint_under_its_parents_key() {
        let (rig, pooled) = pooled_rig(AUTH_PUBLIC).await;
        let key = payer();
        let parent = rig.parent(Some(&key));
        let mut child = nest(parent.id, Some(key));
        child.ask.body = b"credential".to_vec();
        rig.run_nest(&parent, &child).await;
        assert_eq!(pooled.credential_denials.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn a_hook_child_cannot_mint_under_its_parents_key() {
        let (rig, pooled) = pooled_rig(AUTH_PUBLIC).await;
        let key = payer();
        let parent = rig.parent(Some(&key));
        let mut child = bound_nest(
            parent.id,
            &key,
            grant_of("m-example", 1_000_000),
            Arc::default(),
        );
        child.ask.body = b"credential".to_vec();
        rig.run_nest(&parent, &child).await;
        assert_eq!(pooled.credential_denials.load(Ordering::SeqCst), 1);
    }

    /// A nest of `parent`'s on `key`, carrying a well formed host grant bound to `binding`.
    fn granted(parent: u64, key: &Arc<VirtualKey>, binding: &str) -> Nest {
        use busbar_kernel::hook_child::{Cancellation, Constraints, Grant};
        let mut child = nest(parent, Some(Arc::clone(key)));
        child.constraints = Some(Constraints {
            grant: Arc::new(Grant {
                revision: 1,
                plane: "seat".to_string(),
                operation: "POST".to_string(),
                target: "/call/local".to_string(),
                target_binding: binding.to_string(),
                max_input_bytes: 1024,
                max_output_bytes: 1024,
                max_children: 1,
                timeout_ms: 1_000,
                max_budget_micros: 1_000_000,
            }),
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
            cancellation: Arc::new(Cancellation::default()),
        });
        child
    }

    /// SECURITY + MONEY, LEDGER S-R11 part 2 (NEEDS 176, P068; PM ruling 19 Nov 20:27: the v1.5.5
    /// behaviour): a child carrying a host grant bound to one member of its seat's pooled walk is served on
    /// that walk confined to exactly that member ([`PortUpstream::bound_walk`]), never on the whole pool. It
    /// is billed once: one child money unit opened on its parent's admission, its spend capped at the
    /// grant's `max_budget_micros` before anything is walked, and settled when the child ends. A grant
    /// bound to a member outside the pool (outside the group) is refused SCOPE_DENIED before anything
    /// opens (DESIGN-REFINE section 23 step 3).
    #[tokio::test]
    async fn child_grant_on_a_pooled_target_reaches_exactly_that_member_and_is_billed_once() {
        let key = payer();
        let pooled = Pooled::new(&["m-example", "m-example-b"]);
        let rig = seat_rig_walking(
            crate::root::plane_node::node(),
            Some(Arc::clone(&pooled) as Arc<dyn PortUpstream>),
        )
        .await;
        assert!(pooled.money.set(Arc::clone(&rig.money)).is_ok());
        let parent = rig.parent(Some(&key));
        let served = rig
            .run_nest(&parent, &granted(parent.id, &key, "m-example"))
            .await;
        assert_ne!(
            served,
            NestReply::Unserved(CONSTRAINTS_UNAVAILABLE),
            "a child granted a member of the pool is served"
        );
        assert_eq!(
            *pooled.walks.lock().unwrap(),
            [(Some("m-example".to_owned()), 2, true)],
            "one walk, confined to the granted member alone, under the parent's unit and one capped child unit"
        );
        assert_eq!(
            rig.plane.calls.load(Ordering::SeqCst),
            1,
            "the child reached its plane once"
        );
        assert_eq!(
            rig.money.open_units(),
            1,
            "the child's one unit is settled; only the parent's stays open"
        );
        assert_eq!(rig.frames(), [parent.id], "the child's frame is cleaned up");
        assert_eq!(rig.budget.used(), (0, 0), "the child's input is released");

        let pooled = Pooled::new(&["m-example", "m-example-b"]);
        let rig = seat_rig_walking(
            crate::root::plane_node::node(),
            Some(Arc::clone(&pooled) as Arc<dyn PortUpstream>),
        )
        .await;
        assert!(pooled.money.set(Arc::clone(&rig.money)).is_ok());
        let parent = rig.parent(Some(&key));
        assert_eq!(
            rig.run_nest(&parent, &granted(parent.id, &key, "m-other"))
                .await,
            NestReply::Unserved(SCOPE_DENIED),
            "a grant bound outside the pool is denied its scope"
        );
        rig.nothing_ran_or_charged(1, &[parent.id], "outside the pool");
        assert!(
            pooled.walks.lock().unwrap().is_empty(),
            "nothing is walked for it"
        );
    }

    /// The grant of a host-bound child of the rig's seat: plane `seat`, `POST /call/local`, bound to
    /// `binding`, its spend capped at `cap` micros.
    fn grant_of(binding: &str, cap: u64) -> busbar_kernel::hook_child::Grant {
        busbar_kernel::hook_child::Grant {
            revision: 7,
            plane: "seat".to_string(),
            operation: "POST".to_string(),
            target: "/call/local".to_string(),
            target_binding: binding.to_string(),
            max_input_bytes: 1024,
            max_output_bytes: 1024,
            max_children: 1,
            timeout_ms: 1_000,
            max_budget_micros: cap,
        }
    }

    /// A nest of `parent`'s on `key` under `grant`, asked by the hook instance `complexity` (the CHILD
    /// step appends the asking hook to the child's ancestry).
    fn bound_nest(
        parent: u64,
        key: &Arc<VirtualKey>,
        grant: busbar_kernel::hook_child::Grant,
        cancellation: Arc<busbar_kernel::hook_child::Cancellation>,
    ) -> Nest {
        let mut child = nest(parent, Some(Arc::clone(key)));
        child.ancestry = vec![Arc::from("complexity")];
        child.constraints = Some(busbar_kernel::hook_child::Constraints {
            grant: Arc::new(grant),
            deadline: std::time::Instant::now() + std::time::Duration::from_secs(60),
            cancellation,
        });
        child
    }

    /// The rig over a pooled walk of `m-example` and `m-example-b`, its route served `auth`.
    async fn pooled_rig(auth: u32) -> (Rig, Arc<Pooled>) {
        let pooled = Pooled::new(&["m-example", "m-example-b"]);
        let rig = seat_rig_set(Setup {
            auth,
            ..Setup::walking(Some(Arc::clone(&pooled) as Arc<dyn PortUpstream>))
        })
        .await;
        assert!(pooled.money.set(Arc::clone(&rig.money)).is_ok());
        (rig, pooled)
    }

    /// SECURITY, DESIGN-REFINE section 23 step 3: the operator's grant is the approval, so a
    /// host-bound child is served only on the grant's own route. A nest whose seat is another plane
    /// than the grant names, or whose operation or target is not the grant's, is unserved before any
    /// plane call, walk, money unit, input reservation or frame.
    #[tokio::test]
    async fn a_host_bound_child_on_a_route_other_than_its_grants_is_unserved() {
        let key = payer();
        for (case, grant) in [
            (
                "another plane",
                busbar_kernel::hook_child::Grant {
                    plane: "elsewhere".to_string(),
                    ..grant_of("m-example", 1_000_000)
                },
            ),
            (
                "another operation",
                busbar_kernel::hook_child::Grant {
                    operation: "PUT".to_string(),
                    ..grant_of("m-example", 1_000_000)
                },
            ),
            (
                "another target",
                busbar_kernel::hook_child::Grant {
                    target: "/call/other".to_string(),
                    ..grant_of("m-example", 1_000_000)
                },
            ),
        ] {
            assert_eq!(grant.validate(), Ok(()), "{case}: the grant is well formed");
            let (rig, pooled) = pooled_rig(AUTH_PUBLIC).await;
            let parent = rig.parent(Some(&key));
            let child = bound_nest(parent.id, &key, grant, Arc::default());
            assert_eq!(
                rig.run_nest(&parent, &child).await,
                NestReply::Unserved(ROUTE_NOT_GRANTED),
                "{case}"
            );
            rig.nothing_ran_or_charged(1, &[parent.id], case);
            assert!(pooled.walks.lock().unwrap().is_empty(), "{case}: walked");
        }
    }

    /// SECURITY, DESIGN-REFINE section 23 steps 1 and 3 with SEC-NEST (#105) kept: no credential
    /// is copied to any child. A host-bound child is served as its parent's recorded principal (the
    /// operator's grant is the explicit delegation), so a principal route serves it; an ordinary
    /// child of the same parent is still refused there before its plane runs.
    #[tokio::test]
    async fn a_host_bound_child_is_served_as_its_parent_where_an_ordinary_child_is_refused() {
        use busbar_kernel::plane_driver::port_auth::{admit, IssuedFor};
        use busbar_kernel::refusal::CoreRefusals;

        let key = payer();
        let record = UnitRecord {
            principal: Some(Arc::clone(&key)),
            depth: 0,
            delegate: None,
        };
        let child = bound_nest(1, &key, grant_of("m-example", 1_000_000), Arc::default());
        let (money, creds) = child_admission(&record, &child).expect("admitted");
        assert!(
            Arc::ptr_eq(&money, &key),
            "the child spends its parent's admission"
        );
        assert!(creds.bearer.is_none(), "no credential is copied to a child");
        assert!(
            matches!(&creds.principal, Principal::Verified(Subject::Key(as_key)) if Arc::ptr_eq(as_key, &key)),
            "a host-bound child is its parent's recorded principal"
        );
        let admitted = admit(
            9,
            AUTH_PRINCIPAL,
            &creds,
            IssuedFor::nothing(),
            &CoreRefusals::new(),
            "",
            1,
        )
        .await
        .expect("a principal route serves the host-bound child");
        assert!(admitted.identity.is_some(), "served as its parent");

        let (rig, pooled) = pooled_rig(AUTH_PRINCIPAL).await;
        let parent = rig.parent(Some(&key));
        rig.run(&parent, Some(Arc::clone(&key))).await;
        assert_eq!(
            rig.plane.calls.load(Ordering::SeqCst),
            0,
            "an ordinary child is refused on a principal route before its plane runs"
        );
        rig.run_nest(
            &parent,
            &bound_nest(
                parent.id,
                &key,
                grant_of("m-example", 1_000_000),
                Arc::default(),
            ),
        )
        .await;
        assert_eq!(
            rig.plane.calls.load(Ordering::SeqCst),
            1,
            "the host-bound child reaches its plane on the principal route"
        );
        assert_eq!(
            *pooled.walks.lock().unwrap(),
            [(Some("m-example".to_owned()), 2, true)],
            "only the host-bound child walked: its one member, its unit capped"
        );
        assert_eq!(rig.money.open_units(), 1, "both children are settled");
    }

    /// MONEY, DESIGN-REFINE section 23 step 4 (v1.5.5 over_budget): a host-bound child is admitted
    /// on its caller's budget through the parent's admission. With that budget spent it is refused
    /// OVER_BUDGET before anything opens: no walk, plane call, money unit, input or frame, and the
    /// ledger is unchanged to the cent.
    #[tokio::test]
    async fn a_host_bound_child_after_its_callers_budget_is_spent_is_refused_with_nothing_opened() {
        use busbar_kernel::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
        // The group's whole budget is one flat fee of 5 cents.
        let groups = std::collections::BTreeMap::from([(
            "g".to_string(),
            GroupCfg {
                limits: vec![LimitCfg {
                    of: None,
                    metric: LimitMetric::Budget,
                    amount: 5,
                    per: Some(LimitWindow::Month),
                    scope: None,
                    on_exhaust: None,
                    downgrade_to: None,
                    on_exhaustion: None,
                }],
                ..GroupCfg::default()
            },
        )]);
        let pooled = Pooled::new(&["m-example", "m-example-b"]);
        let rig = seat_rig_set(Setup {
            cost: priced(5, groups),
            ..Setup::walking(Some(Arc::clone(&pooled) as Arc<dyn PortUpstream>))
        })
        .await;
        assert!(pooled.money.set(Arc::clone(&rig.money)).is_ok());
        let key = Arc::new(VirtualKey {
            id: "nest-grouped".into(),
            enabled: true,
            group: Some("g".into()),
            ..Default::default()
        });
        // The parent is admitted while the group has budget; one ordinary request of the same key
        // then spends the whole budget with its flat fee.
        let parent = rig.parent(Some(&key));
        let _spent = rig
            .gov
            .try_admit(&rig.cost, &key, "", ARRIVED)
            .expect("the budget covers exactly one flat fee");
        let before = rig.ledger(&key).await;
        let child = bound_nest(
            parent.id,
            &key,
            grant_of("m-example", 1_000_000),
            Arc::default(),
        );
        assert_eq!(
            rig.run_nest(&parent, &child).await,
            NestReply::Unserved(OVER_BUDGET)
        );
        rig.nothing_ran_or_charged(1, &[parent.id], "budget spent");
        assert!(pooled.walks.lock().unwrap().is_empty(), "nothing is walked");
        assert_eq!(
            rig.ledger(&key).await,
            before,
            "the refused child is charged nothing"
        );
    }

    /// A walk that reports `units` input units on the member lane `m` for the unit it walks, at its
    /// one checkpoint, and ends the session as the port does when that checkpoint cuts the unit
    /// (`port_session::within_budget`: refused R_BUDGET); otherwise it runs the session.
    struct Spending {
        units: u64,
        money: std::sync::OnceLock<Arc<PlaneMoney>>,
        checkpoints: Mutex<Vec<busbar_kernel::plane_driver::Checkpoint>>,
    }

    impl PortUpstream for Spending {
        fn reaches_member(&self, member: &str) -> bool {
            member == "m-example"
        }
        fn bound_lane(&self, member: &str) -> Option<Arc<str>> {
            self.reaches_member(member)
                .then(|| Arc::from(format!("seat\u{1f}{member}")))
        }
        fn walk<'a>(
            &'a self,
            _: SessionFacts,
            _: SessionRun<'a>,
        ) -> BoxFut<'a, Result<Ran, SessionError>> {
            Box::pin(async { Err(SessionError::NotDriven) })
        }
        fn bound_walk<'a>(
            &'a self,
            _: &'a str,
            facts: SessionFacts,
            run: SessionRun<'a>,
        ) -> BoxFut<'a, Result<Ran, SessionError>> {
            use busbar_kernel::plane_driver::{Checkpoint, MoneySeam};
            let money = self.money.get().expect("the rig's money is bound");
            let ctx = busbar_kernel::teller::UnitCtx {
                call: busbar_contract::caps::CallId::UNBOUND,
                key: facts.unit,
                origin: busbar_contract::caps::OriginKind::Client,
                session: None,
                generation: busbar_kernel::registry::Generation::FIRST,
                admin_listener: false,
                kernel_verb_only: false,
            };
            money.served(&ctx, "m", "acme");
            let checkpoint = money.checkpoint(
                &ctx,
                &[busbar_contract::measurement::UnitCount {
                    class: 0,
                    source: busbar_contract::measurement::UNITS_REPORTED,
                    amount: self.units,
                }],
            );
            let cut = checkpoint == Checkpoint::Cut;
            self.checkpoints.lock().unwrap().push(checkpoint);
            if cut {
                return Box::pin(async {
                    Err(SessionError::CoreRefused(
                        busbar_plugin_sdk::fail::refused::R_BUDGET,
                    ))
                });
            }
            Box::pin(run.alone())
        }
    }

    /// MONEY, DESIGN-REFINE section 23 step 4 (hook README: a child that used anything is billed
    /// even if its answer is rejected): a host-bound child's spend is capped at its grant's
    /// `max_budget_micros`. A child whose usage crosses the cap is cut, billed exactly what it used
    /// (never the cap, never nothing) and its CHILD step answers LIMIT. The ledger before and after
    /// differs by exactly the child's priced usage: 30,000 units at one micro each, 3 cents.
    #[tokio::test]
    async fn a_host_bound_child_over_its_spend_cap_is_billed_what_it_used_and_answers_limit() {
        use busbar_plugin_sdk::host_side::needs::NeedErr;
        let spending = Arc::new(Spending {
            units: 30_000,
            money: std::sync::OnceLock::new(),
            checkpoints: Mutex::new(Vec::new()),
        });
        let rig = seat_rig_set(Setup {
            cost: priced(0, Default::default()),
            classes: token_classes(),
            ..Setup::walking(Some(Arc::clone(&spending) as Arc<dyn PortUpstream>))
        })
        .await;
        assert!(spending.money.set(Arc::clone(&rig.money)).is_ok());
        let key = payer();
        let parent = rig.parent(Some(&key));
        let before = rig.ledger(&key).await;
        let child = bound_nest(
            parent.id,
            &key,
            grant_of("m-example", 20_000),
            Arc::default(),
        );
        let reply = rig.run_nest(&parent, &child).await;
        assert_eq!(
            *spending.checkpoints.lock().unwrap(),
            [busbar_kernel::plane_driver::Checkpoint::Cut],
            "the child's usage crossed its grant's cap"
        );
        assert_eq!(reply, NestReply::Failed(CHILD_OVER_CAP));
        assert_eq!(
            busbar_kernel::hook_child::outcome(reply, 1024),
            Err(NeedErr::Limit),
            "the CHILD step answers LIMIT"
        );
        assert_eq!(rig.money.open_units(), 1, "the child's unit is settled");
        assert_eq!(rig.frames(), [parent.id], "the child's frame is cleaned up");
        let after = rig.ledger(&key).await;
        assert_eq!(
            after.0 - before.0,
            3,
            "billed exactly its priced usage (30,000 micros), not the 20,000 micro cap"
        );
    }

    /// AUDIT, DESIGN-REFINE section 23 step 6: a host-bound child writes exactly one audit record
    /// naming its parent unit, the hook instance that asked and its grant's revision; an ordinary
    /// child writes none here.
    #[tokio::test]
    async fn a_host_bound_child_writes_one_audit_record_naming_its_parent_hook_and_grant() {
        let key = payer();
        let (rig, _pooled) = pooled_rig(AUTH_PUBLIC).await;
        let parent = rig.parent(Some(&key));
        rig.run(&parent, Some(Arc::clone(&key))).await;
        assert!(
            rig.audit.0.lock().unwrap().is_empty(),
            "an ordinary child writes no child record"
        );
        let child = bound_nest(
            parent.id,
            &key,
            grant_of("m-example", 1_000_000),
            Arc::default(),
        );
        let reply = rig.run_nest(&parent, &child).await;
        assert!(matches!(reply, NestReply::Answered { .. }), "{reply:?}");
        assert_eq!(
            *rig.audit.0.lock().unwrap(),
            [(
                CHILD_AUDIT_ACTION.to_owned(),
                format!("unit:{} hook:complexity grant_revision:7", parent.id),
                "answered",
                "nest-payer".to_owned(),
            )]
        );
    }

    /// The rig with a second plane instance `other` beside its seat (index 1): the same plane
    /// image on the same core, its own caller and its own claim of the public `/call/local`.
    fn neighbour_rig(rig: Rig) -> (Rig, NativeInvocationAdmission) {
        let caller = Caller::issue(
            &busbar_kernel::seal::acquire(),
            Arc::from("other-seat"),
            KindCode::Plane,
        );
        let admission = rig.core.admit_native_invocation(&caller).unwrap();
        let mut other = rig.snapshot.served.ports[0].clone();
        other.instance = "other".into();
        other.driver = Arc::new(
            PortDriver::new(
                Arc::clone(&rig.plane) as Arc<dyn PlanePort>,
                Arc::clone(&rig.core),
                caller,
                Arc::new(busbar_kernel::refusal::CoreRefusals::new()),
                &|_| None,
            )
            .unwrap(),
        );
        let mut served = rig.snapshot.served.clone();
        served.ports.push(other);
        let snapshot = Arc::new(DispatchSnapshot {
            served,
            post: Arc::clone(&rig.snapshot.post),
            guests: Default::default(),
            listings: Default::default(),
            frames: Mutex::default(),
        });
        *rig.plane.snapshot.lock().unwrap() = Some(Arc::downgrade(&snapshot));
        (Rig { snapshot, ..rig }, admission)
    }

    /// SECURITY, PLANE ISOLATION (I1/X20, OD4): a unit nests only into its own plane instance's
    /// claims. An ordinary nest from the seat's unit that selects the route another instance
    /// claims, a public route that asks no principal, is refused with the coded cross-claim
    /// reason before that plane runs, any money opens, input is reserved or a frame is retained,
    /// and writes one `nest_refused` audit record naming the parent unit, the asking instance and the
    /// selected instance (BUSBAR-7113's published page). The operator's grant naming that instance
    /// is the one way across: its host-bound child is not refused for crossing.
    #[tokio::test]
    async fn a_plane_nesting_into_another_planes_unauthenticated_route_is_refused() {
        let key = payer();
        let (rig, _pooled) = pooled_rig(AUTH_PUBLIC).await;
        let (rig, _admission) = neighbour_rig(rig);
        let parent = rig.parent(Some(&key));
        let reply = NativeNests::run(
            Arc::clone(&rig.snapshot),
            &parent.context,
            &nest(parent.id, Some(Arc::clone(&key))),
            1,
            ROUTE,
            &*rig.audit,
        )
        .await;
        assert!(
            matches!(reply, NestReply::Unserved(why) if why.starts_with("cross_claim:")),
            "a cross-plane nest is refused with the coded cross-claim reason: {reply:?}"
        );
        rig.nothing_ran_or_charged(1, &[parent.id], "cross-plane nest");
        {
            let audit = rig.audit.0.lock().unwrap();
            assert_eq!(
                audit.len(),
                1,
                "one audit record per refused nest: {audit:?}"
            );
            let (action, resource, outcome, principal) = &audit[0];
            assert_eq!(action, "nest_refused");
            assert_eq!(
                *resource,
                format!(
                    "unit:{} asking:seat instance:other reason:{NEST_CROSS_CLAIM}",
                    parent.id
                ),
                "the row names the parent unit, the asking and the selected instance"
            );
            assert_eq!(*outcome, "refused");
            assert_eq!(principal, "nest-payer");
        }

        let child = bound_nest(
            parent.id,
            &key,
            busbar_kernel::hook_child::Grant {
                plane: "other".to_string(),
                ..grant_of("m-example", 1_000_000)
            },
            Arc::default(),
        );
        let granted = NativeNests::run(
            Arc::clone(&rig.snapshot),
            &parent.context,
            &child,
            1,
            ROUTE,
            &*rig.audit,
        )
        .await;
        assert!(
            matches!(granted, NestReply::Answered { .. }),
            "the operator's grant naming the other instance crosses: {granted:?}"
        );
    }

    /// BUSBAR-7113: the cross-claim refusal logs its code with the parent unit and the instances;
    /// the operator's grant naming the other instance crosses and logs nothing.
    #[tokio::test]
    async fn a_cross_plane_nest_logs_busbar_7113_and_a_granted_one_does_not() {
        #[derive(Clone, Default)]
        struct Printed(Arc<Mutex<Vec<u8>>>);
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
        let lines = || -> Vec<String> {
            String::from_utf8(printed.0.lock().unwrap().clone())
                .unwrap()
                .lines()
                .filter(|line| line.contains("diag=BUSBAR-7113"))
                .map(str::to_owned)
                .collect()
        };
        let key = payer();
        let (rig, _pooled) = pooled_rig(AUTH_PUBLIC).await;
        let (rig, _admission) = neighbour_rig(rig);
        let parent = rig.parent(Some(&key));
        assert!(lines().is_empty(), "nothing logged before the nest");
        let reply = NativeNests::run(
            Arc::clone(&rig.snapshot),
            &parent.context,
            &nest(parent.id, Some(Arc::clone(&key))),
            1,
            ROUTE,
            &*rig.audit,
        )
        .await;
        assert!(
            matches!(reply, NestReply::Unserved(why) if why.starts_with("cross_claim:")),
            "{reply:?}"
        );
        let refused = lines();
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].contains("other"),
            "names the instance: {refused:?}"
        );

        let child = bound_nest(
            parent.id,
            &key,
            busbar_kernel::hook_child::Grant {
                plane: "other".to_string(),
                ..grant_of("m-example", 1_000_000)
            },
            Arc::default(),
        );
        let granted = NativeNests::run(
            Arc::clone(&rig.snapshot),
            &parent.context,
            &child,
            1,
            ROUTE,
            &*rig.audit,
        )
        .await;
        assert!(matches!(granted, NestReply::Answered { .. }), "{granted:?}");
        assert_eq!(lines().len(), 1, "the grant crosses without a new line");
    }

    /// Every event's level and `diag` field (`""` when it carries none).
    #[derive(Clone, Default)]
    struct Diags(Arc<std::sync::Mutex<Vec<(tracing::Level, String)>>>);

    impl<S: tracing::Subscriber> tracing_subscriber::Layer<S> for Diags {
        fn on_event(
            &self,
            event: &tracing::Event<'_>,
            _: tracing_subscriber::layer::Context<'_, S>,
        ) {
            struct Diag(String);
            impl tracing::field::Visit for Diag {
                fn record_debug(
                    &mut self,
                    field: &tracing::field::Field,
                    value: &dyn std::fmt::Debug,
                ) {
                    if field.name() == "diag" {
                        self.0 = format!("{value:?}");
                    }
                }
            }
            let mut diag = Diag(String::new());
            event.record(&mut diag);
            self.0
                .lock()
                .unwrap()
                .push((*event.metadata().level(), diag.0));
        }
    }

    /// The `diag` codes of the WARN events this thread emits while `future` runs.
    async fn warned<T>(future: impl std::future::Future<Output = T>) -> (T, Vec<String>) {
        use tracing_subscriber::layer::SubscriberExt;
        let seen = Diags::default();
        let subscriber = tracing_subscriber::registry().with(seen.clone());
        let guard = tracing::subscriber::set_default(subscriber);
        tracing::callsite::rebuild_interest_cache();
        let out = future.await;
        drop(guard);
        let warned = seen
            .0
            .lock()
            .unwrap()
            .iter()
            .filter(|(level, _)| *level == tracing::Level::WARN)
            .map(|(_, diag)| diag.clone())
            .collect();
        (out, warned)
    }

    /// SECURITY, PLANE ISOLATION (THREAT_MODEL.md:292-296, "a cross-plane nest is logged as
    /// BUSBAR-7113"): the refused ordinary nest into another plane instance's route emits exactly
    /// one WARN line carrying `diag = BUSBAR-7113` (`PLANE_NEST_CROSS_CLAIM`). The control: the
    /// operator's grant naming that instance crosses and logs no 7113 line.
    #[tokio::test]
    async fn a_refused_cross_plane_nest_logs_exactly_one_busbar_7113_warning() {
        let key = payer();
        let (rig, _pooled) = pooled_rig(AUTH_PUBLIC).await;
        let (rig, _admission) = neighbour_rig(rig);
        let parent = rig.parent(Some(&key));
        let (reply, lines) = warned(NativeNests::run(
            Arc::clone(&rig.snapshot),
            &parent.context,
            &nest(parent.id, Some(Arc::clone(&key))),
            1,
            ROUTE,
            &*rig.audit,
        ))
        .await;
        assert!(
            matches!(reply, NestReply::Unserved(why) if why.starts_with("cross_claim:")),
            "a cross-plane nest is refused with the coded cross-claim reason: {reply:?}"
        );
        assert_eq!(
            busbar_kernel::diagnostics::PLANE_NEST_CROSS_CLAIM
                .banner()
                .to_string(),
            "BUSBAR-7113"
        );
        assert_eq!(
            lines
                .iter()
                .filter(|diag| diag.as_str() == "BUSBAR-7113")
                .count(),
            1,
            "a refused cross-plane nest logs exactly one BUSBAR-7113 warning: {lines:?}"
        );

        let child = bound_nest(
            parent.id,
            &key,
            busbar_kernel::hook_child::Grant {
                plane: "other".to_string(),
                ..grant_of("m-example", 1_000_000)
            },
            Arc::default(),
        );
        let (granted, lines) = warned(NativeNests::run(
            Arc::clone(&rig.snapshot),
            &parent.context,
            &child,
            1,
            ROUTE,
            &*rig.audit,
        ))
        .await;
        assert!(
            matches!(granted, NestReply::Answered { .. }),
            "the operator's grant naming the other instance crosses: {granted:?}"
        );
        assert!(
            !lines.iter().any(|diag| diag == "BUSBAR-7113"),
            "a granted crossing logs no BUSBAR-7113 line: {lines:?}"
        );
    }

    /// BUSBAR-7113: an ordinary nest into a route another plane instance claims is refused and
    /// logs one WARN diagnostic naming the parent unit, the asking instance and the selected one.
    #[tokio::test]
    async fn a_nest_into_a_route_another_plane_instance_claims_is_refused_with_busbar_7113() {
        let key = payer();
        let (rig, _pooled) = pooled_rig(AUTH_PUBLIC).await;
        let (rig, _admission) = neighbour_rig(rig);
        let parent = rig.parent(Some(&key));
        let (guard, captured) = crate::root::test_plugins::capture_logs();
        let reply = NativeNests::run(
            Arc::clone(&rig.snapshot),
            &parent.context,
            &nest(parent.id, Some(Arc::clone(&key))),
            1,
            ROUTE,
            &*rig.audit,
        )
        .await;
        drop(guard);
        assert!(
            matches!(reply, NestReply::Unserved(why) if why.starts_with("cross_claim:")),
            "a cross-plane nest is refused: {reply:?}"
        );
        let logged = crate::root::test_plugins::captured_text(&captured);
        assert_eq!(
            logged.matches("BUSBAR-7113").count(),
            1,
            "exactly one BUSBAR-7113 line: {logged}"
        );
        assert!(logged.contains("WARN"), "{logged}");
        assert!(logged.contains(&format!("unit={}", parent.id)), "{logged}");
        assert!(logged.contains("selected=other"), "{logged}");
    }

    /// A walk that cancels its parent once it is walked, then never ends.
    struct Cancelling(Arc<busbar_kernel::hook_child::Cancellation>);

    impl PortUpstream for Cancelling {
        fn reaches_member(&self, member: &str) -> bool {
            member == "m-example"
        }
        fn walk<'a>(
            &'a self,
            _: SessionFacts,
            _: SessionRun<'a>,
        ) -> BoxFut<'a, Result<Ran, SessionError>> {
            Box::pin(async { Err(SessionError::NotDriven) })
        }
        fn bound_walk<'a>(
            &'a self,
            _: &'a str,
            _: SessionFacts,
            _: SessionRun<'a>,
        ) -> BoxFut<'a, Result<Ran, SessionError>> {
            self.0.cancel();
            Box::pin(std::future::pending())
        }
    }

    /// DESIGN-REFINE section 23 step 5: a host-bound child runs under its parent's cancellation. A
    /// child of a parent already cancelled opens nothing; a child whose parent is cancelled while it
    /// runs ends at once, its unit settled and its frame dropped.
    #[tokio::test]
    async fn a_host_bound_child_ends_with_its_parents_cancellation() {
        let key = payer();
        let (rig, pooled) = pooled_rig(AUTH_PUBLIC).await;
        let parent = rig.parent(Some(&key));
        let cancelled = Arc::new(busbar_kernel::hook_child::Cancellation::default());
        cancelled.cancel();
        let child = bound_nest(parent.id, &key, grant_of("m-example", 1_000_000), cancelled);
        assert_eq!(
            rig.run_nest(&parent, &child).await,
            NestReply::Unserved(NEST_PARENT_GONE)
        );
        rig.nothing_ran_or_charged(1, &[parent.id], "cancelled before");
        assert!(pooled.walks.lock().unwrap().is_empty());

        let cancellation = Arc::new(busbar_kernel::hook_child::Cancellation::default());
        let rig = seat_rig_set(Setup::walking(Some(
            Arc::new(Cancelling(Arc::clone(&cancellation))) as Arc<dyn PortUpstream>,
        )))
        .await;
        let parent = rig.parent(Some(&key));
        let child = bound_nest(
            parent.id,
            &key,
            grant_of("m-example", 1_000_000),
            cancellation,
        );
        let ended = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            rig.run_nest(&parent, &child),
        )
        .await;
        assert_eq!(
            ended.ok(),
            Some(NestReply::Failed(NEST_UNREAD)),
            "the child ends when its parent is cancelled"
        );
        assert_eq!(rig.money.open_units(), 1, "the child's unit is settled");
        assert_eq!(rig.frames(), [parent.id], "the child's frame is dropped");
    }

    /// Retire the parent while its child runs, as its unit's cleanup does: its frame goes, its
    /// own share of the admitted request is dropped, its money settles and its record ends.
    /// `child_frame_too`: the child's own nested frame is cancelled as well.
    fn retire_parent(rig: &Rig, parent: Parent, child_frame_too: bool) {
        let Parent {
            id,
            context,
            lease,
            _unit: unit,
        } = parent;
        let core = Arc::clone(&rig.core);
        let billing = rig.billing.clone();
        *rig.plane.on_enter.lock().unwrap() =
            Some(Box::new(move |snapshot: &Arc<DispatchSnapshot>| {
                let mut frames = snapshot.frames.lock().unwrap();
                frames.remove(&id);
                if child_frame_too {
                    frames.clear();
                }
                drop(frames);
                drop(lease);
                billing.settle(UnitKey::new(id), end_of(200, true));
                drop(unit);
                core.units().ended(id);
            }));
        drop(context);
    }

    /// The nest's run, after `retire_parent` armed the plane: what the plane saw inside the
    /// crossing, and that the child's end released everything.
    async fn run_after_parent_retirement(child_frame_too: bool) -> Entered {
        let key = payer();
        let rig = seat_rig().await;
        let parent = rig.parent(Some(&key));
        let context = parent.context.clone();
        let id = parent.id;
        retire_parent(&rig, parent, child_frame_too);
        let served = NativeNests::run(
            Arc::clone(&rig.snapshot),
            &context,
            &nest(id, Some(Arc::clone(&key))),
            0,
            ROUTE,
            &*rig.audit,
        )
        .await;
        assert_ne!(served, NestReply::Unserved(NEST_PARENT_GONE));
        let entered = rig
            .plane
            .entered
            .lock()
            .unwrap()
            .take()
            .expect("the child reached its plane");
        assert_eq!(
            rig.budget.used(),
            (0, 0),
            "the child's end released its input"
        );
        assert!(
            rig.budget.try_enter(AdmissionClass::Data).is_ok(),
            "the child's end released the one Data admission"
        );
        assert!(rig.frames().is_empty());
        assert_eq!(rig.money.open_units(), 0, "the child settled its own unit");
        entered
    }

    /// SECURITY (v1.6 `nested_frame_carries_the_same_admitted_request_after_parent_retirement`,
    /// PROOF-093-F row 409): a native child's input is a copy reserved from its parent's admitted
    /// request, and the child keeps that one Data admission after the parent retires, until the
    /// child itself ends.
    #[tokio::test]
    async fn nested_frame_carries_the_same_admitted_request_after_parent_retirement() {
        assert_eq!(
            run_after_parent_retirement(false).await,
            (ASK.to_vec(), (ASK.len(), ASK.len()), true, 1),
            "after the parent retired: the child's input copy is charged to the parent's request, \
             which still holds the single Data admission, and only the child's frame remains"
        );
    }

    /// SECURITY (v1.6 `cancelled_nested_frame_does_not_retire_its_retained_input_lease`,
    /// PROOF-093-F row 410): with the parent retired and the child's nested frame cancelled too,
    /// the input the child retains still owns the admitted request until the child ends.
    #[tokio::test]
    async fn cancelled_nested_frame_does_not_retire_its_retained_input_lease() {
        assert_eq!(
            run_after_parent_retirement(true).await,
            (ASK.to_vec(), (ASK.len(), ASK.len()), true, 0),
            "with no frame left the retained input alone still owns the Data admission"
        );
    }

    /// v1.6 `cancelling_a_nested_collector_drops_its_live_producer` (PROOF-093-F row 412): a
    /// native nest's collector (its reply sink) owns the child's registration and money. Dropping
    /// it while the child is live and has produced part of an answer (its parent cancelled)
    /// settles the child's unit, ends its record and drops its frame; the parent is untouched.
    #[tokio::test]
    async fn cancelling_a_nested_collector_drops_its_live_producer() {
        let key = payer();
        let rig = seat_rig().await;
        let parent = rig.parent(Some(&key));
        let child = rig
            .billing
            .child(
                UnitKey::new(parent.id),
                &key,
                &PortSeat::instance_lane("seat"),
                Arc::from(Vec::<String>::new()),
            )
            .expect("the child opens on its parent's admission");
        let id = child.ctx.key;
        rig.core.units().admitted_for(
            id.get(),
            &rig.caller,
            UnitRecord {
                principal: Some(Arc::clone(&key)),
                depth: 1,
                delegate: None,
            },
        );
        rig.snapshot.frames.lock().unwrap().insert(
            id.get(),
            DispatchFrame {
                request: parent.lease.clone(),
            },
        );
        let collector = Reply {
            state: Mutex::default(),
            bound: NEST_REPLY_MAX,
            owner: Some(Child {
                snapshot: Arc::clone(&rig.snapshot),
                core: Arc::clone(&rig.core),
                billing: rig.billing.clone(),
                id,
            }),
        };
        assert!(collector.items(vec![
            ToClient::Head {
                status: 200,
                fields: vec![(b"opaque field".to_vec(), b"\0value".to_vec())],
            },
            ToClient::Body(bytes::Bytes::from_static(b"one piece")),
        ]));
        assert_eq!(rig.money.open_units(), 2, "parent and live child");
        drop(collector);
        assert_eq!(
            rig.money.open_units(),
            1,
            "the child's unit is settled with its collector"
        );
        assert!(
            rig.core.units().get(id.get()).is_none(),
            "the child's record ends with its collector"
        );
        assert_eq!(rig.frames(), [parent.id], "the child's frame is dropped");
        assert!(
            rig.core.units().get(parent.id).is_some(),
            "the parent is untouched"
        );
        drop(child);
    }

    /// Group `g` limited to `amount` of `metric` (monthly, but for the concurrency gauge), every
    /// core request charging a flat fee of 5 cents: a budget of 5 is spent by one such request.
    fn grouped(
        metric: busbar_kernel::config::groups::LimitMetric,
        amount: u64,
    ) -> std::collections::BTreeMap<String, busbar_kernel::config::groups::GroupCfg> {
        use busbar_kernel::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
        std::collections::BTreeMap::from([(
            "g".to_string(),
            GroupCfg {
                limits: vec![LimitCfg {
                    of: None,
                    metric,
                    amount,
                    per: (metric != LimitMetric::Concurrent).then_some(LimitWindow::Month),
                    scope: None,
                    on_exhaust: None,
                    downgrade_to: None,
                    on_exhaustion: None,
                }],
                ..GroupCfg::default()
            },
        )])
    }

    /// The payer, a member of group `g`.
    fn grouped_payer() -> Arc<VirtualKey> {
        Arc::new(VirtualKey {
            id: "nest-grouped".into(),
            enabled: true,
            group: Some("g".into()),
            ..Default::default()
        })
    }

    /// The rig over a pooled walk of `m-example`, its money priced by `cost`.
    async fn pooled_priced(cost: Arc<CostBasis>) -> (Rig, Arc<Pooled>) {
        let pooled = Pooled::new(&["m-example"]);
        let rig = seat_rig_set(Setup {
            cost,
            ..Setup::walking(Some(Arc::clone(&pooled) as Arc<dyn PortUpstream>))
        })
        .await;
        assert!(pooled.money.set(Arc::clone(&rig.money)).is_ok());
        (rig, pooled)
    }

    /// The ordinary nest of `of`'s (a live unit `depth - 1` deep) on `key`.
    fn nest_at(of: &Parent, key: &Arc<VirtualKey>, depth: u32) -> Nest {
        let mut child = nest(of.id, Some(Arc::clone(key)));
        child.depth = depth;
        child
    }

    /// MONEY, issue #409 (v1.5.5 `a_child_nested_after_the_budget_is_spent_is_refused_and_charged_nothing`,
    /// LEDGER M-5/F-10) on the checked native nest, for the children the host-bound case
    /// (`a_host_bound_child_after_its_callers_budget_is_spent_is_refused_with_nothing_opened`) does
    /// not reach: an ordinary child nested after the budget its parent was admitted on is spent, and
    /// a grandchild (a nest of a live child opened while the budget held), are both refused
    /// OVER_BUDGET, judged in the original parent's window, never on a fresh admission. Nothing
    /// runs or is walked, no money unit, input or frame opens, and the ledger is unchanged.
    #[tokio::test]
    async fn an_ordinary_child_or_grandchild_after_the_budget_is_spent_is_refused_over_budget() {
        use busbar_kernel::config::groups::LimitMetric;
        let key = grouped_payer();

        let (rig, pooled) = pooled_priced(priced(5, grouped(LimitMetric::Budget, 5))).await;
        let parent = rig.parent(Some(&key));
        rig.spend_budget(&key);
        let before = rig.ledger(&key).await;
        assert_eq!(
            rig.run(&parent, Some(Arc::clone(&key))).await,
            NestReply::Unserved(OVER_BUDGET),
            "an ordinary child after the budget is spent"
        );
        rig.nothing_ran_or_charged(1, &[parent.id], "ordinary child over budget");
        assert!(pooled.walks.lock().unwrap().is_empty(), "nothing is walked");
        assert_eq!(rig.ledger(&key).await, before, "charged nothing");

        let (rig, pooled) = pooled_priced(priced(5, grouped(LimitMetric::Budget, 5))).await;
        let parent = rig.parent(Some(&key));
        let child = rig.child_of(&parent, &key);
        rig.spend_budget(&key);
        let before = rig.ledger(&key).await;
        assert_eq!(
            rig.run_nest(&child, &nest_at(&child, &key, 2)).await,
            NestReply::Unserved(OVER_BUDGET),
            "a grandchild is judged on the original parent's budget"
        );
        rig.nothing_ran_or_charged(2, &[parent.id, child.id], "grandchild over budget");
        assert!(pooled.walks.lock().unwrap().is_empty(), "nothing is walked");
        assert_eq!(rig.ledger(&key).await, before, "charged nothing");
    }

    /// MONEY, issue #409: an unpriced child is never served. A keyed parent with no money admission
    /// of its own (no unit on the book), and a parent whose serving seat is published with no
    /// billing, both refuse their child PARENT_ADMISSION before anything runs, is walked or opens.
    #[tokio::test]
    async fn an_unpriced_child_is_refused_before_anything_opens() {
        let key = payer();

        let (rig, pooled) = pooled_rig(AUTH_PUBLIC).await;
        let parent = rig.registered(Some(&key), None);
        assert_eq!(
            rig.run(&parent, Some(Arc::clone(&key))).await,
            NestReply::Unserved(PARENT_ADMISSION),
            "a keyed parent with no money admission"
        );
        rig.nothing_ran_or_charged(0, &[parent.id], "parent with no money admission");
        assert!(pooled.walks.lock().unwrap().is_empty(), "nothing is walked");

        let rig = seat_rig_set(Setup {
            billed: false,
            ..Setup::walking(None)
        })
        .await;
        let parent = rig.parent(Some(&key));
        assert_eq!(
            rig.run(&parent, Some(Arc::clone(&key))).await,
            NestReply::Unserved(PARENT_ADMISSION),
            "a seat published with no billing"
        );
        rig.nothing_ran_or_charged(1, &[parent.id], "seat with no billing");
    }

    /// MONEY, issue #409: a grandchild (a nest of a live, accrued child) is served on the very
    /// admission its original parent was admitted on: one more unit sharing that admission, never a
    /// second request admission, fee or concurrency hold. Group `g` admits one request at a time;
    /// the parent holds it, so a fresh admission of the key is refused throughout, yet the
    /// grandchild is served, and once every unit of the lineage settles the one hold is free again.
    /// The original parent retiring first changes nothing: the live child still carries the
    /// admission its descendants ride.
    #[tokio::test]
    async fn a_grandchild_rides_its_original_parents_admission_and_takes_no_second_one() {
        use busbar_kernel::config::groups::LimitMetric;
        let key = grouped_payer();

        let (rig, pooled) = pooled_priced(priced(5, grouped(LimitMetric::Concurrent, 1))).await;
        let parent = rig.parent(Some(&key));
        let child = rig.child_of(&parent, &key);
        assert!(
            rig.billing.open(rig.admit(&key)).is_err(),
            "precondition: the parent holds the group's one request"
        );
        let served = rig.run_nest(&child, &nest_at(&child, &key, 2)).await;
        assert!(
            !matches!(served, NestReply::Unserved(_)),
            "the grandchild is served on the original admission: {served:?}"
        );
        assert_eq!(rig.plane.calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            pooled.walks.lock().unwrap().first().map(|walk| walk.1),
            Some(3),
            "walked under the parent's, the child's and its own unit"
        );
        assert_eq!(rig.money.open_units(), 2, "the grandchild's unit settled");
        assert_eq!(rig.frames(), [parent.id, child.id]);
        assert_eq!(rig.budget.used(), (0, 0));
        assert!(
            rig.billing.open(rig.admit(&key)).is_err(),
            "the parent still holds the one request: the grandchild took no hold of its own"
        );
        rig.billing
            .settle(UnitKey::new(child.id), end_of(200, true));
        rig.billing
            .settle(UnitKey::new(parent.id), end_of(200, true));
        assert_eq!(rig.money.open_units(), 0);
        assert!(
            rig.billing.open(rig.admit(&key)).is_ok(),
            "the lineage held exactly the one original request, released once it all settled"
        );

        // The original parent retires while its child is live: the grandchild still rides the
        // admission the child carries.
        let (rig, pooled) = pooled_priced(priced(5, grouped(LimitMetric::Concurrent, 1))).await;
        let parent = rig.parent(Some(&key));
        let child = rig.child_of(&parent, &key);
        rig.billing
            .settle(UnitKey::new(parent.id), end_of(200, true));
        rig.core.units().ended(parent.id);
        rig.snapshot.frames.lock().unwrap().remove(&parent.id);
        let served = rig.run_nest(&child, &nest_at(&child, &key, 2)).await;
        assert!(
            !matches!(served, NestReply::Unserved(_)),
            "the grandchild of a retired parent's live child is served: {served:?}"
        );
        assert_eq!(
            pooled.walks.lock().unwrap().first().map(|walk| walk.1),
            Some(2),
            "walked under the child's and its own unit"
        );
        assert!(
            rig.billing.open(rig.admit(&key)).is_err(),
            "the live child still holds the original request"
        );
        rig.billing
            .settle(UnitKey::new(child.id), end_of(200, true));
        assert_eq!(rig.money.open_units(), 0);
        assert!(
            rig.billing.open(rig.admit(&key)).is_ok(),
            "released once the whole lineage settled"
        );
    }

    /// MONEY + SECURITY, issue #409: a reload publishes a new generation (its own snapshot, seat and
    /// billing book) while a parent of the old one is in flight. The parent's nest is served by the
    /// generation it retains and billed on that generation's book, the parent's own; the new
    /// generation never adopts it (a foreign book): run there, the nest is refused NEST_PARENT_GONE
    /// and the new generation runs, opens and charges nothing.
    #[tokio::test]
    async fn a_retained_generation_serves_its_parents_child_on_its_own_book_across_reload() {
        let key = payer();
        let old = seat_rig().await;
        let parent = old.parent(Some(&key));
        let new = seat_rig().await;

        assert_eq!(
            new.run(&parent, Some(Arc::clone(&key))).await,
            NestReply::Unserved(NEST_PARENT_GONE),
            "the new generation does not adopt a parent of the old one"
        );
        new.nothing_ran_or_charged(0, &[], "the new generation");

        let books = Arc::new(Mutex::new(None));
        {
            let books = Arc::clone(&books);
            let old_money = Arc::clone(&old.money);
            let new_money = Arc::clone(&new.money);
            *old.plane.on_enter.lock().unwrap() =
                Some(Box::new(move |_: &Arc<DispatchSnapshot>| {
                    *books.lock().unwrap() = Some((old_money.open_units(), new_money.open_units()));
                }));
        }
        let served = old.run(&parent, Some(Arc::clone(&key))).await;
        assert!(
            !matches!(served, NestReply::Unserved(_)),
            "the retained generation serves its parent's child: {served:?}"
        );
        assert_eq!(old.plane.calls.load(Ordering::SeqCst), 1);
        assert_eq!(new.plane.calls.load(Ordering::SeqCst), 0);
        assert_eq!(
            *books.lock().unwrap(),
            Some((2, 0)),
            "the child's unit opened on the parent's own book, none on the new one"
        );
        assert_eq!(old.money.open_units(), 1, "the child settled on its book");
        assert_eq!(new.money.open_units(), 0);
        assert_eq!(old.frames(), [parent.id]);
    }

    /// A parent as a gate finds it: registered, its walk resolved, its money not asked. It holds no money unit.
    fn unasked(
        rig: &Rig,
        key: &Arc<VirtualKey>,
    ) -> (
        Parent,
        busbar_kernel::plane_driver::request_admission::RequestMemberSetReceipt,
    ) {
        use busbar_kernel::plane_driver::request_admission::{RequestAllocation, RequestRoutes};
        let id = 1 << 40;
        assert!(rig.core.units().pre_admitted_for(
            id,
            &rig.caller,
            UnitRecord {
                principal: Some(Arc::clone(key)),
                depth: 0,
                delegate: None,
            },
        ));
        let lease = rig.budget.try_enter(AdmissionClass::Data).unwrap();
        rig.snapshot.frames.lock().unwrap().insert(
            id,
            DispatchFrame {
                request: lease.clone(),
            },
        );
        let context =
            InvocationContext::new(Arc::clone(&rig.generation), rig.caller.clone(), id).unwrap();
        let receipt = RequestAllocation::new(context.clone(), Arc::clone(&rig.cost), ARRIVED)
            .unwrap()
            .local(&RequestRoutes::new("nest-seat", None, None, None).unwrap())
            .unwrap();
        let parent = Parent {
            id,
            context,
            lease,
            _unit: None,
        };
        (parent, receipt)
    }

    /// MONEY: a child asked by a gate, before its parent's money, opens its own unit on the caller's key (there is no
    /// parent admission to share), capped at its grant's spend, and is billed exactly what it used.
    #[tokio::test]
    async fn a_host_bound_child_before_its_parents_money_is_billed_as_a_request_of_its_own() {
        let spending = Arc::new(Spending {
            units: 30_000,
            money: std::sync::OnceLock::new(),
            checkpoints: Mutex::new(Vec::new()),
        });
        let rig = seat_rig_set(Setup {
            cost: priced(0, Default::default()),
            classes: token_classes(),
            ..Setup::walking(Some(Arc::clone(&spending) as Arc<dyn PortUpstream>))
        })
        .await;
        assert!(spending.money.set(Arc::clone(&rig.money)).is_ok());
        let key = payer();
        let (parent, _receipt) = unasked(&rig, &key);
        let before = rig.ledger(&key).await;
        let child = bound_nest(
            parent.id,
            &key,
            grant_of("m-example", 20_000),
            Arc::default(),
        );
        assert_eq!(
            rig.run_nest(&parent, &child).await,
            NestReply::Failed(CHILD_OVER_CAP),
            "its spend is capped at its grant's"
        );
        assert_eq!(rig.ledger(&key).await.0 - before.0, 3);
        assert_eq!(rig.money.open_units(), 0, "the child's unit is settled");
        assert_eq!(rig.frames(), [parent.id], "the child's frame is cleaned up");
        assert_eq!(rig.budget.used(), (0, 0), "the child's input is released");
    }

    /// A walk whose far end never answers.
    struct Hanging;

    impl PortUpstream for Hanging {
        fn reaches_member(&self, member: &str) -> bool {
            member == "m-example"
        }
        fn bound_lane(&self, member: &str) -> Option<Arc<str>> {
            self.reaches_member(member)
                .then(|| Arc::from(format!("seat\u{1f}{member}")))
        }
        fn walk<'a>(
            &'a self,
            _: SessionFacts,
            _: SessionRun<'a>,
        ) -> BoxFut<'a, Result<Ran, SessionError>> {
            Box::pin(std::future::pending())
        }
        fn bound_walk<'a>(
            &'a self,
            _: &'a str,
            _: SessionFacts,
            _: SessionRun<'a>,
        ) -> BoxFut<'a, Result<Ran, SessionError>> {
            Box::pin(std::future::pending())
        }
    }

    /// LIMITS: a child is ended at its grant's deadline and has given its concurrency slot back by the time it is
    /// answered, so a key allowed one request at a time is not refused by its own timed-out child.
    #[tokio::test]
    async fn a_host_bound_child_is_ended_at_its_deadline_and_holds_no_slot_after_it() {
        use busbar_kernel::config::groups::{GroupCfg, LimitCfg, LimitMetric};
        let groups = std::collections::BTreeMap::from([(
            "g".to_string(),
            GroupCfg {
                limits: vec![LimitCfg {
                    of: None,
                    metric: LimitMetric::Concurrent,
                    amount: 1,
                    per: None,
                    scope: None,
                    on_exhaust: None,
                    downgrade_to: None,
                    on_exhaustion: None,
                }],
                ..GroupCfg::default()
            },
        )]);
        let rig = seat_rig_set(Setup {
            cost: priced(0, groups),
            ..Setup::walking(Some(Arc::new(Hanging) as Arc<dyn PortUpstream>))
        })
        .await;
        let key = Arc::new(VirtualKey {
            id: "nest-single".into(),
            enabled: true,
            group: Some("g".into()),
            ..Default::default()
        });
        let (parent, _receipt) = unasked(&rig, &key);
        let mut child = bound_nest(
            parent.id,
            &key,
            grant_of("m-example", 1_000_000),
            Arc::default(),
        );
        child.constraints.as_mut().unwrap().deadline =
            std::time::Instant::now() + std::time::Duration::from_millis(50);
        let reply = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            rig.run_nest(&parent, &child),
        )
        .await
        .expect("the child is ended at its deadline");
        assert_eq!(reply, NestReply::Failed(CHILD_TIMED_OUT));
        assert_eq!(rig.money.open_units(), 0, "the child is settled");
        assert!(
            rig.billing.open(rig.admit(&key)).is_ok(),
            "the key's one slot is free for the request that asked"
        );
    }

    /// LIMITS: such a child is judged by every limit of its caller's chain. Refused, it runs, opens and charges nothing.
    #[tokio::test]
    async fn a_host_bound_child_before_its_parents_money_is_held_to_its_callers_limits() {
        use busbar_kernel::config::groups::{GroupCfg, LimitCfg, LimitMetric, LimitWindow};
        let groups = std::collections::BTreeMap::from([(
            "g".to_string(),
            GroupCfg {
                limits: vec![LimitCfg {
                    of: None,
                    metric: LimitMetric::Requests,
                    amount: 1,
                    per: Some(LimitWindow::Month),
                    scope: None,
                    on_exhaust: None,
                    downgrade_to: None,
                    on_exhaustion: None,
                }],
                ..GroupCfg::default()
            },
        )]);
        let pooled = Pooled::new(&["m-example"]);
        let rig = seat_rig_set(Setup {
            cost: priced(0, groups),
            ..Setup::walking(Some(Arc::clone(&pooled) as Arc<dyn PortUpstream>))
        })
        .await;
        assert!(pooled.money.set(Arc::clone(&rig.money)).is_ok());
        let key = Arc::new(VirtualKey {
            id: "nest-limited".into(),
            enabled: true,
            group: Some("g".into()),
            ..Default::default()
        });
        let (parent, _receipt) = unasked(&rig, &key);
        let _spent = rig
            .gov
            .try_admit(&rig.cost, &key, "", ARRIVED)
            .expect("the group's one request");
        let child = bound_nest(
            parent.id,
            &key,
            grant_of("m-example", 1_000_000),
            Arc::default(),
        );
        assert_eq!(
            rig.run_nest(&parent, &child).await,
            NestReply::Unserved(OVER_LIMIT)
        );
        rig.nothing_ran_or_charged(0, &[parent.id], "the caller's limit is spent");
        assert!(pooled.walks.lock().unwrap().is_empty(), "nothing is walked");
    }
}

/// DESIGN-REFINE section 23 at the generation's boot gate: a hook's `child_dispatch` grant is
/// judged against the serving planes this generation publishes, through the same nest table the
/// CHILD step is routed by. Its `plane` is a serving plane's root term, its operation and target
/// select exactly one route and that route is the plane's own, and its `target_binding` is a member
/// that route's walk reaches; anything else refuses the generation, naming the hook.
mod child_grants {
    use super::*;
    use busbar_kernel::hook_child::Grant;

    /// A walk that reaches exactly its named members and is never driven here.
    struct Reaches(&'static [&'static str]);

    impl PortUpstream for Reaches {
        fn reaches_member(&self, member: &str) -> bool {
            self.0.contains(&member)
        }
        fn walk<'a>(
            &'a self,
            _facts: SessionFacts,
            _run: SessionRun<'a>,
        ) -> BoxFut<'a, Result<Ran, SessionError>> {
            Box::pin(async { Err(SessionError::NotDriven) })
        }
    }

    fn grant() -> Grant {
        Grant {
            revision: 1,
            plane: "decisions".into(),
            operation: "POST".into(),
            target: "/classify".into(),
            target_binding: "classifier".into(),
            max_input_bytes: 16384,
            max_output_bytes: 65536,
            max_children: 1,
            timeout_ms: 1000,
            max_budget_micros: 1_000_000,
        }
    }

    /// Two serving planes: `decisions` (POST /classify, walking classifier and small) and `llm`
    /// (POST /v1/chat/completions, walking large), in seat order.
    fn judged(grant: &Grant, decisions_walk: Option<&dyn PortUpstream>) -> Result<(), String> {
        let decisions = routes(&[(3, "/classify", METHOD_POST)]);
        let llm = routes(&[(2, "/v1/chat/completions", METHOD_POST)]);
        let nests = NativeNests::seal(
            Vec::new(),
            &[("decisions", &decisions), ("llm", &llm)],
            |_, _| true,
        )
        .unwrap();
        let large = Reaches(&["large"]);
        let seats = [
            GrantSeat {
                term: "decisions",
                walk: decisions_walk,
            },
            GrantSeat {
                term: "llm",
                walk: Some(&large),
            },
        ];
        nests.admit_child_grants([("complexity", grant)], &seats)
    }

    const WALK: Reaches = Reaches(&["classifier", "small"]);

    #[test]
    fn a_grant_on_the_planes_own_route_and_member_is_admitted() {
        judged(&grant(), Some(&WALK)).expect("admitted");
        // A hook with no grant asks for nothing: there is nothing to judge.
        let decisions = routes(&[(3, "/classify", METHOD_POST)]);
        let nests =
            NativeNests::seal(Vec::new(), &[("decisions", &decisions)], |_, _| true).unwrap();
        nests
            .admit_child_grants(std::iter::empty::<(&str, &Grant)>(), &[])
            .expect("no grant, nothing refused");
    }

    #[test]
    fn a_grant_naming_no_serving_plane_term_refuses_the_generation() {
        let bad = Grant {
            plane: "classifier".into(),
            ..grant()
        };
        let err = judged(&bad, Some(&WALK)).expect_err("refused");
        assert!(err.contains("hooks.complexity.child_dispatch"), "{err}");
    }

    #[test]
    fn a_target_no_route_serves_refuses_the_generation() {
        let bad = Grant {
            target: "/rank".into(),
            ..grant()
        };
        let err = judged(&bad, Some(&WALK)).expect_err("refused");
        assert!(err.contains("selects 0 routes"), "{err}");
    }

    #[test]
    fn a_target_another_planes_route_serves_refuses_the_generation() {
        // The CHILD step is routed by target alone: a grant whose target is another plane's route
        // would run there, so it is refused, never admitted under the plane it names.
        let bad = Grant {
            target: "/v1/chat/completions".into(),
            target_binding: "large".into(),
            ..grant()
        };
        let err = judged(&bad, Some(&WALK)).expect_err("refused");
        assert!(err.contains("hooks.complexity.child_dispatch"), "{err}");
        assert!(err.contains("selects 0 routes"), "{err}");
    }

    #[test]
    fn a_binding_the_routes_walk_cannot_reach_refuses_the_generation() {
        let bad = Grant {
            target_binding: "large".into(),
            ..grant()
        };
        let err = judged(&bad, Some(&WALK)).expect_err("refused");
        assert!(
            err.contains("hooks.complexity.child_dispatch.target_binding"),
            "{err}"
        );
        // A seat that forwards nothing reaches no member.
        let err = judged(&grant(), None).expect_err("refused");
        assert!(
            err.contains("hooks.complexity.child_dispatch.target_binding"),
            "{err}"
        );
    }
}

/// NEST_REPLY_MAX is 16 MiB (16777216): a nested reply gathering exactly 16 * 1024 * 1024 bytes is
/// answered, one byte more overflows it and the child's answer is unread.
#[test]
fn nest_reply_max_admits_n_and_refuses_n_plus_one() {
    assert_eq!(NEST_REPLY_MAX, 16_777_216);
    let head = || ToClient::Head {
        status: 200,
        fields: vec![],
    };
    let at_cap = reply(NEST_REPLY_MAX);
    assert!(at_cap.items(vec![head(), ToClient::Body(vec![0u8; 16_777_216].into())]));
    assert!(
        matches!(at_cap.answer(), NestReply::Answered { status: 200, .. }),
        "a reply of exactly 16 MiB is answered"
    );
    let over = reply(NEST_REPLY_MAX);
    assert!(!over.items(vec![head(), ToClient::Body(vec![0u8; 16_777_217].into())]));
    assert_eq!(over.answer(), NestReply::Failed(NEST_UNREAD));
    let split = reply(NEST_REPLY_MAX);
    assert!(split.items(vec![head(), ToClient::Body(vec![0u8; 16_777_216].into())]));
    assert!(
        !split.items(vec![ToClient::Body(vec![0u8; 1].into())]),
        "one byte past 16 MiB"
    );
    assert_eq!(split.answer(), NestReply::Failed(NEST_UNREAD));
}
