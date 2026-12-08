// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF §8.6, §11.3, §12.4, §12.11 (PLANE-DRIVER slice 9): one whole session over the port (intents, FORWARD, the
//! attempt walk, EXHAUSTED, end and the books), the production ticket door, and the unit books over `PortMoney`.
//! The plane is scripted; the member walk, the far end and the money seam are fakes.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

use busbar_contract::caps::{OriginKind, ReasonCode};
use busbar_contract::measurement::UnitCount;
use busbar_contract::UnitKey;
use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller};
use busbar_plugin_sdk::plane::{AUDIT_APPLIED, FROM_CORE, P_EXHAUSTED, P_LOOKUP, W_MEMBER};
use busbar_ports::plane::{PlaneIn, PlaneOut, TargetIn};
use busbar_ports::{FactRef, PortError};

use super::{Books, Drive, TicketGate, UnitBooks};
use crate::plane_driver::cancel::{CancelBill, Checkpoint, MoneySeam};
use crate::plane_driver::port_auth::TicketDoor;
use crate::plane_driver::port_intents::{IntentHost, Looked, Namespace, Resolver, WorkOutcome};
use crate::plane_driver::port_money::{AuditRow, PortMoney};
use crate::plane_driver::port_session::{finish, Calls, Effects, SessionError, ToClient};
use crate::plane_driver::port_upstream::{
    Candidate, Failure, Members, SendFailed, UpOpen, UpReply, UpSend, Whole,
};

/// A session with no walk, driven to its end on a test runtime.
fn run_session<K: Calls + ?Sized>(
    calls: &K,
    req: &PlaneIn<'_>,
    body: &[u8],
    drive: Drive<'_>,
) -> Result<super::Ran, SessionError> {
    finish(super::run_session(calls, req, body, drive))
}

/// A session over a walk and a carrier, driven to its end on a test runtime.
fn run_walked<K: Calls + ?Sized, M: Members, S: UpSend>(
    calls: &K,
    req: &PlaneIn<'_>,
    body: &[u8],
    drive: Drive<'_, M, S>,
) -> Result<super::Ran, SessionError> {
    finish(super::run_session(calls, req, body, drive))
}
use crate::plane_driver::usage::{Ending, SessionUsage};
use crate::plane_driver::AuditSink;
use crate::plane_grants::{TicketAdmitted, TicketDenied, TicketMint, Tickets};
use crate::plugin_records::{CommitOp, CommitOutcome, RecordsDenied, Scope};
use crate::refusal::CoreRefusals;
use crate::registry::Generation;
use crate::teller::{Ended, UnitCtx};

#[derive(Clone)]
enum It {
    Respond(u16),
    Emit,
    Body(&'static [u8]),
    End,
    Forward,
    Want(u32, &'static str),
    Lookup(&'static [u8]),
    /// A STORE in the caller's scope (`LK_CALLER`) of this key.
    Store(&'static [u8]),
    UpMethod(&'static str),
    UpPath(&'static str),
    UpEnd,
    Usage(&'static str, u64),
    Audit(&'static str),
    Fact(u32, &'static str),
    /// The request's projected conversation (`PlaneOut::Conversation`), as a hook sees it.
    Conversation(&'static [u8]),
    /// OUTPUT-GATE: the output document (`chat1.out`) stated of the answer's client records.
    Output(&'static [u8]),
    /// OUTPUT-GATE: OUTPUT_UNREAD, the answer hands out content its OUTPUT does not state.
    Unread,
    /// RENDEZVOUS on client exchange 1 with these flags (RV_ACCEPT: the caller's offer).
    Rendezvous(u32),
    /// ATTEMPT: the plane fails the attempt with this verdict (class FC_SERVER), the walk moves on.
    Attempt(u32),
    /// WORK(WORK_OPEN) of `/runs/1` (an ordinary open: no run lifetime).
    WorkOpen,
}

fn play(items: &[It], sink: &mut dyn FnMut(PlaneOut<'_>)) {
    for it in items {
        sink(match it {
            It::Emit => PlaneOut::Emit {
                carrier: 1,
                bytes: b"must stay held",
            },
            It::Respond(status) => PlaneOut::Respond { status: *status },
            It::Body(b) => PlaneOut::Body(b),
            It::End => PlaneOut::End,
            It::Forward => PlaneOut::Forward { stream: false },
            It::Want(k, v) => PlaneOut::Want(*k, FactRef::Text(v)),
            It::Lookup(key) => PlaneOut::Lookup {
                flags: 0,
                limit: 1,
                key,
            },
            It::Store(key) => PlaneOut::Store {
                flags: busbar_plugin_sdk::plane::LK_CALLER,
                ttl_s: 60,
                key,
                value: b"record",
            },
            It::UpMethod(m) => PlaneOut::UpMethod(m),
            It::UpPath(p) => PlaneOut::UpPath(p),
            It::UpEnd => PlaneOut::UpEnd,
            It::Usage(class, amount) => PlaneOut::Ledger {
                thing: class,
                total_micros: *amount * 1_000_000,
            },
            It::Fact(k, v) => PlaneOut::Fact(*k, FactRef::Text(v)),
            It::Conversation(bytes) => PlaneOut::Conversation(bytes),
            It::Output(bytes) => PlaneOut::Output {
                content_type: "chat1.out",
                bytes,
            },
            It::Unread => PlaneOut::OutputUnread,
            It::Rendezvous(flags) => PlaneOut::Rendezvous {
                exchange: 1,
                flags: *flags,
                description: "caller-offer",
            },
            It::Attempt(verdict) => PlaneOut::Attempt {
                verdict: *verdict,
                class: busbar_plugin_sdk::plane::FC_SERVER,
                retry_after_s: 0,
                reason: "why",
            },
            It::WorkOpen => PlaneOut::Work {
                check: 9,
                op: busbar_plugin_sdk::plane::WORK_OPEN,
                target: Some("/runs/1"),
                reference: None,
                lifetime_s: None,
            },
            It::Audit(action) => PlaneOut::Audit {
                verdict: AUDIT_APPLIED,
                action,
                resource: "r",
            },
        });
    }
}

struct Live;

/// The pieces the plane was handed, one entry per call.
type PieceLog = Mutex<Vec<(u32, u32, u32, Vec<u8>)>>;

#[derive(Default)]
struct Plane {
    usage_facts: u64,
    /// The usage classes the plane declared at describe: the only ones a session keeps.
    classes: &'static [&'static str],
    resource_scoped: bool,
    request: Vec<It>,
    upstream: Mutex<VecDeque<Vec<It>>>,
    pieces: Mutex<VecDeque<Vec<It>>>,
    end: Vec<It>,
    fault_pieces: bool,
    piece_log: PieceLog,
    /// For each `upstream` call, how many pieces the plane had been handed before it.
    upstream_after: Mutex<Vec<usize>>,
    render_log: Mutex<Vec<(u32, Vec<u8>)>>,
    /// The conversations the plane rewrote its request to, one entry per applied rewrite.
    rewrites: Mutex<Vec<Vec<u8>>>,
    /// `rewrite` answers R_INVALID: the hook's rewrite does not fit this request (IF 8.6), and the
    /// plane keeps the original.
    rewrite_unfit: bool,
    /// The top-level keys a hook's REWRITE may carry for this plane (D_REWRITE_KEY); none = it takes no REWRITE.
    rewrite_keys: Vec<Box<str>>,
    /// The fact keys the plane declares (D_FACT_KEY): (key, FK_* flags, name).
    fact_keys: Vec<(u32, u32, Box<str>)>,
    /// Every route declares one media session per request (one RV_ACCEPT, no remote leg); else none (closed).
    media: bool,
    /// With `media`: the accepts every route declares, when more than one.
    media_accepts: u32,
}

fn nope() -> PortError {
    PortError::Refused {
        code: 1,
        text: "no".into(),
        error: None,
    }
}

impl Calls for Plane {
    type Session = Live;

    fn rewrite_keys(&self) -> &[Box<str>] {
        &self.rewrite_keys
    }

    fn usage_metadata(&self) -> (u64, Arc<[busbar_ports::plane::UsageClass]>) {
        let classes: Vec<busbar_ports::plane::UsageClass> = self
            .classes
            .iter()
            .map(|class| busbar_ports::plane::UsageClass {
                class: (*class).into(),
                expected_units: None,
            })
            .collect();
        (self.usage_facts, classes.into())
    }

    fn resource_scoped(&self, _: u32) -> bool {
        self.resource_scoped
    }

    fn fact_keys(&self) -> &[(u32, u32, Box<str>)] {
        &self.fact_keys
    }

    fn route_media(&self, _: u32) -> crate::plane_driver::port_session::MediaRule {
        if !self.media {
            return crate::plane_driver::port_session::MediaRule::Closed;
        }
        crate::plane_driver::port_session::MediaRule::Declared(busbar_ports::plane::RouteMedia {
            accepts: self.media_accepts.max(1),
            flags: 0,
        })
    }

    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<Live, PortError> {
        assert!(
            !self.resource_scoped,
            "resource admission must finish before request dispatch"
        );
        play(&self.request, sink);
        Ok(Live)
    }

    fn piece(
        &self,
        _: &mut Live,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.piece_log
            .lock()
            .unwrap()
            .push((from, exchange, flags, bytes.to_vec()));
        if self.fault_pieces {
            return Err(nope());
        }
        let items = self.pieces.lock().unwrap().pop_front().unwrap_or_default();
        play(&items, sink);
        Ok(())
    }

    fn rewrite(
        &self,
        _: &mut Live,
        conversation: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        if self.rewrite_unfit {
            return Err(PortError::Refused {
                code: busbar_plugin_sdk::fail::refused::R_INVALID,
                text: "the rewrite does not fit the request".into(),
                error: None,
            });
        }
        self.rewrites.lock().unwrap().push(conversation.to_vec());
        Ok(())
    }

    fn end(&self, _: Live, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        play(&self.end, sink);
        Ok(())
    }

    fn render(
        &self,
        _: &PlaneIn<'_>,
        what: u32,
        arg: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.render_log.lock().unwrap().push((what, arg.to_vec()));
        Err(nope())
    }

    fn probe(&self, _: &TargetIn<'_>, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<Live, PortError> {
        Err(nope())
    }

    fn upstream(
        &self,
        _: &mut Live,
        _: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        let handed = self.piece_log.lock().unwrap().len();
        self.upstream_after.lock().unwrap().push(handed);
        let items = self
            .upstream
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_default();
        play(&items, sink);
        Ok(())
    }
}

struct Quiet;

impl Effects for Quiet {
    fn emit(&self, _: u64, _: &[u8]) {}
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

#[derive(Default)]
struct Log(Mutex<Vec<String>>);

impl Books for Log {
    fn ended(&self, ending: Ending, usage: &SessionUsage) {
        let classes = usage.last().len();
        self.0
            .lock()
            .unwrap()
            .push(format!("ended {ending:?} classes={classes}"));
    }

    fn audit(&self, row: &AuditRow) {
        self.0.lock().unwrap().push(format!("audit {}", row.action));
    }

    fn end_user(&self, user: &str) {
        self.0.lock().unwrap().push(format!("user {user}"));
    }
}

struct Store;

impl IntentHost for Store {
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

fn candidate() -> Candidate {
    Candidate {
        member_set: "pool".into(),
        qualified_member: "fixture-member".into(),
        identity: crate::plane_driver::port_upstream::TargetIdentity::Registration,
        resource: None,
        upstream: "m1".into(),
        provider: "{}".into(),
        base_path: "/v1".into(),
        flags: 0,
        params: Vec::new(),
    }
}

#[derive(Default)]
struct Walk {
    queue: VecDeque<Candidate>,
    served: Vec<String>,
    failed: usize,
    /// The Retry-After the walk states once it is exhausted.
    wait: Option<u32>,
    /// Why the walk sent nothing (a `FACT_UNSENT` value), once it is exhausted.
    unsent: Option<u32>,
    /// The refusal the walk's own judgement gives the unit once it is exhausted.
    refusal: Option<u32>,
    /// The carrier the walk's last member, a Caller source, read (BYOK-MODEL rule 7), once it is exhausted.
    carrier: Option<Box<str>>,
    /// The walk an admitted request resolves against (the egress walk's own, made for its unit).
    request: Option<crate::plane_driver::request_admission::RequestWalk>,
}

impl Members for Walk {
    fn request_walk(&self) -> Option<&crate::plane_driver::request_admission::RequestWalk> {
        self.request.as_ref()
    }
    fn select_request(
        &mut self,
        receipt: &crate::plane_driver::request_admission::RequestMemberSetReceipt,
        _: &crate::plane_driver::port_upstream::Wants,
    ) -> bool {
        self.request.is_some() && receipt.walk_key().is_some()
    }
    async fn next(&mut self, _: &crate::plane_driver::port_upstream::Wants) -> Option<Candidate> {
        self.queue.pop_front()
    }
    fn declined(&mut self, _: &Candidate) {}
    fn failed(&mut self, _: &Candidate, _: &Failure) {
        self.failed += 1;
    }
    fn served(&mut self, member: &Candidate) {
        self.served.push(member.upstream.to_string());
    }
    fn retry_after(&self) -> Option<u32> {
        self.wait
    }
    fn unsent(&self) -> Option<u32> {
        self.unsent
    }
    fn refusal(&self) -> Option<u32> {
        self.refusal
    }
    fn caller_carrier(&self) -> Option<Box<str>> {
        self.carrier.clone()
    }
}

struct Far;

impl UpSend for Far {
    type Rest<'a> = Whole;

    async fn open<'a>(
        &'a mut self,
        _: &'a Candidate,
        _: crate::plane_driver::port_session::UpExchange,
    ) -> Result<UpOpen<Whole>, SendFailed> {
        Ok(UpReply {
            status: 200,
            headers: Vec::new(),
            body: b"ok".to_vec(),
        }
        .opened())
    }
}

fn run(plane: &Plane, walk: Option<&mut Walk>, books: &Log) -> Result<super::Ran, SessionError> {
    let store = Store;
    let resolver = Resolver::new(&store, Some([1; 32]));
    let refusals = CoreRefusals::new();
    let mut far = Far;
    let (members, send): (Option<&mut Walk>, Option<&mut Far>) = match walk {
        Some(w) => (Some(w), Some(&mut far)),
        None => (None, None),
    };
    run_walked(
        plane,
        &req(),
        b"{}",
        Drive {
            resolver: &resolver,
            members,
            send,
            protocol: "openai",
            refusals: &refusals,
            effects: &Quiet,
            books,
            carrier: None,
        },
    )
}

fn forwarding() -> Plane {
    let plane = Plane {
        request: vec![It::Forward, It::Want(W_MEMBER, "m")],
        ..Plane::default()
    };
    *plane.upstream.lock().unwrap() =
        VecDeque::from([vec![It::UpMethod("POST"), It::UpPath("/p"), It::UpEnd]]);
    *plane.pieces.lock().unwrap() =
        VecDeque::from([vec![It::Respond(200)], vec![It::Body(b"hi")], vec![It::End]]);
    plane
}

#[test]
fn a_resource_scoped_route_cannot_execute_without_completed_admission() {
    let plane = Plane {
        resource_scoped: true,
        request: vec![It::Respond(200), It::End],
        ..Plane::default()
    };
    let books = Log::default();
    assert!(matches!(
        run(&plane, None, &books),
        Err(SessionError::NotDriven)
    ));
    assert!(books.0.lock().unwrap().is_empty());
}

#[test]
fn pending_money_refusal_holds_emits_even_without_hooks() {
    use crate::host_services::{
        InvocationContext, KernelServices, Nest, NestDone, NestRoute, ServingGeneration,
    };
    use crate::plane_driver::port_admission::Pending;
    use crate::plane_driver::request_admission::{RequestAllocation, RequestDomain, RequestRoutes};
    use crate::refusal::RefusalMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    struct NoChildren;
    impl NestRoute for NoChildren {
        fn nest(&self, _: InvocationContext, _: Nest, _: NestDone) {
            panic!("no child before admission");
        }
    }
    let core = Arc::new(KernelServices::new());
    let caller = busbar_contract::services::Caller::for_test(
        Arc::from("seat"),
        busbar_contract::kinds::codes::KindCode::Plane,
    );
    let _lease = core.admit_native_invocation(&caller).unwrap();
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
    let calls = Arc::new(AtomicUsize::new(0));
    let count = calls.clone();
    let pending = Pending::new(
        allocation,
        Arc::new(RequestRoutes::new("seat", None, None, None).unwrap()),
        None,
        move |receipt| {
            assert_eq!(receipt.domain(), &RequestDomain::Local);
            count.fetch_add(1, Ordering::SeqCst);
            Err(CoreRefusals::new().for_core(0, busbar_plugin_sdk::fail::refused::R_POLICY))
        },
    );
    struct Waiting<'a>(&'a Pending);
    impl Effects for Waiting<'_> {
        fn admission(&self) -> Option<&Pending> {
            Some(self.0)
        }
        fn invocation(&self) -> Option<&InvocationContext> {
            Some(self.0.context())
        }
        fn emit(&self, _: u64, _: &[u8]) {
            panic!("money refusal must not release emitted bytes");
        }
    }
    let plane = Plane {
        request: vec![It::Emit, It::Respond(200), It::End],
        ..Plane::default()
    };
    let store = Store;
    let resolver = Resolver::new(&store, None);
    let refusals = CoreRefusals::new();
    let effects = Waiting(&pending);
    let result = run_session(
        &plane,
        &req(),
        b"{}",
        Drive {
            resolver: &resolver,
            members: None,
            send: None,
            protocol: "test",
            refusals: &refusals,
            effects: &effects,
            books: &pending,
            carrier: None,
        },
    );
    assert!(
        matches!(result, Err(SessionError::AdmissionRefused(_))),
        "{result:?}"
    );
    assert_eq!(calls.load(Ordering::SeqCst), 1);
    assert!(!pending.context().effects_allowed());
}

/// TC1 (designer 2A-sec-B 16:19, binding; RC7 owed): through the serve path, an UNGRANTED caller's credential is
/// never captured. On a seat whose set `p` is a Caller-source set, a session with a pending admission FORWARDs to
/// `p`: the key's grant is judged when its walk resolves (`Pending::resolve_walk`, the one reach check), and only a
/// walk the key may take has its members selected, the step at which the walk's far end is made and captures the
/// head (`PortEgress::far_end`, here done by the walk's `select_request` exactly as the far end does it:
/// `AdmittedHead::capture`). A key holding `allowed_pools: ["*"]` but no `allow_caller_credential` is refused 403
/// with ZERO captures (the work counter and the walk's own count stay still) and its money never asked; the control,
/// the same request under `allow_caller_credential: [p]`, captures once and goes on to its money.
#[test]
fn tc1_an_ungranted_callers_credential_is_never_captured_on_the_serve_path() {
    use crate::auth_bindings::caller_source::{
        caller_work, choose_carrier, AdmittedHead, CallerUnit, CALLER_CREDENTIAL_KIND,
    };
    use crate::host_services::{
        InvocationContext, KernelServices, Nest, NestDone, NestRoute, ServingGeneration,
    };
    use crate::plane_driver::port_admission::Pending;
    use crate::plane_driver::request_admission::{RequestAllocation, RequestRoutes, RequestWalk};
    use crate::refusal::RefusalMap;
    use busbar_contract::records::ScopeRef;
    use std::sync::atomic::{AtomicUsize, Ordering};
    const SETTINGS: &str = r##"{"$defs":{"set":{"properties":{"members":{"items":{"properties":{"reasoning":{}}}}}}},"properties":{"models":{"additionalProperties":{"properties":{"upstream_model":{"x-busbar-role":"upstream-name"},"default_max_tokens":{},"reasoning":{},"prompt_caching":{}}}},"pools":{"additionalProperties":{"$ref":"#/$defs/set"}}},"additionalProperties":{"$ref":"#/$defs/set"}}"##;
    struct NoChildren;
    impl NestRoute for NoChildren {
        fn nest(&self, _: InvocationContext, _: Nest, _: NestDone) {
            panic!("no child before admission");
        }
    }
    /// The walk of the request: selecting its members makes the far end, which captures the caller's carrier.
    struct Capturing {
        request: RequestWalk,
        captures: usize,
    }
    impl Members for Capturing {
        fn request_walk(&self) -> Option<&RequestWalk> {
            Some(&self.request)
        }
        fn select_request(
            &mut self,
            receipt: &crate::plane_driver::request_admission::RequestMemberSetReceipt,
            _: &crate::plane_driver::port_upstream::Wants,
        ) -> bool {
            let held = AdmittedHead::capture(
                &[Box::from("x-upstream-key")],
                CallerUnit::default(),
                |keep| keep("x-upstream-key", &b"sk-callers-own"[..]),
            );
            drop(held);
            self.captures += 1;
            receipt.walk_key().is_some()
        }
        async fn next(
            &mut self,
            _: &crate::plane_driver::port_upstream::Wants,
        ) -> Option<Candidate> {
            None
        }
        fn declined(&mut self, _: &Candidate) {}
        fn failed(&mut self, _: &Candidate, _: &Failure) {}
        fn served(&mut self, _: &Candidate) {}
    }
    struct Waiting<'a>(&'a Pending);
    impl Effects for Waiting<'_> {
        fn admission(&self) -> Option<&Pending> {
            Some(self.0)
        }
        fn invocation(&self) -> Option<&InvocationContext> {
            Some(self.0.context())
        }
        fn emit(&self, _: u64, _: &[u8]) {}
    }
    // The seat's catalog: the set `p` is Caller-source (its member's carrier fixed at assembly), `q` is not.
    let routes = {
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
                settings_schema: Some(SETTINGS.into()),
                caller_carriers: Vec::new(),
            }],
        )
        .unwrap();
        let mut plan = resolved.catalogs.remove("seat").unwrap();
        let walk = plan.select("p").expect("the set `p` is held").to_owned();
        let carrier = choose_carrier(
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
        Arc::new(
            RequestRoutes::new("seat", Some(Arc::from("pool")), Some(Arc::new(plan)), None)
                .unwrap(),
        )
    };
    // One session on the serve path under a key holding `scopes`: its result, the captures the walk made (by its own
    // count and by the work counter) and how many times its money was asked.
    let serve = |unit: u64, scopes: Vec<ScopeRef>| {
        let core = Arc::new(KernelServices::new());
        let caller = busbar_contract::services::Caller::for_test(
            Arc::from("seat"),
            busbar_contract::kinds::codes::KindCode::Plane,
        );
        let _lease = core.admit_native_invocation(&caller).unwrap();
        assert!(core.units().pre_admitted_for(
            unit,
            &caller,
            crate::host_units::UnitRecord {
                principal: Some(Arc::new(busbar_contract::records::VirtualKey {
                    id: "caller".into(),
                    enabled: true,
                    allowed_scopes: Some(scopes),
                    ..Default::default()
                })),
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
        let mut walk = Capturing {
            request: RequestWalk::new(&context).unwrap(),
            captures: 0,
        };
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
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        let pending = Pending::new(allocation, Arc::clone(&routes), None, move |_| {
            count.fetch_add(1, Ordering::SeqCst);
            Err(CoreRefusals::new().for_core(0, busbar_plugin_sdk::fail::refused::R_POLICY))
        });
        let plane = Plane {
            request: vec![It::Forward, It::Want(W_MEMBER, "p")],
            ..Plane::default()
        };
        let store = Store;
        let resolver = Resolver::new(&store, None);
        let refusals = CoreRefusals::new();
        let effects = Waiting(&pending);
        let mut far = Far;
        let work = caller_work();
        let result = run_walked(
            &plane,
            &req(),
            b"{}",
            Drive {
                resolver: &resolver,
                members: Some(&mut walk),
                send: Some(&mut far),
                protocol: "openai",
                refusals: &refusals,
                effects: &effects,
                books: &pending,
                carrier: None,
            },
        );
        (
            result,
            walk.captures,
            caller_work() - work,
            asked.load(Ordering::SeqCst),
        )
    };
    for (unit, case, scopes) in [
        (
            81,
            "allowed_pools: [*], no allow_caller_credential",
            vec![ScopeRef::of("pool", crate::plane_grants::grant::ALL_ITEMS)],
        ),
        (
            82,
            "allow_caller_credential of another set",
            vec![ScopeRef::of(CALLER_CREDENTIAL_KIND, "q")],
        ),
    ] {
        let (result, captures, work, asked) = serve(unit, scopes);
        assert!(
            matches!(result, Err(SessionError::AdmissionRefused(_))),
            "{case}: refused at its walk: {result:?}"
        );
        assert_eq!(captures, 0, "{case}: the walk captured nothing");
        assert_eq!(work, 0, "{case}: no head line was copied or read");
        assert_eq!(asked, 0, "{case}: its money was never asked");
    }
    let (result, captures, work, asked) =
        serve(83, vec![ScopeRef::of(CALLER_CREDENTIAL_KIND, "p")]);
    assert!(
        matches!(result, Err(SessionError::AdmissionRefused(_))),
        "control: refused by its money only: {result:?}"
    );
    assert_eq!(
        (captures, work, asked),
        (1, 1, 1),
        "control: the granted caller's walk captures once, then its money is asked"
    );
}

fn statuses(client: &[ToClient]) -> Vec<String> {
    client
        .iter()
        .map(|c| match c {
            ToClient::Head { status, .. } => format!("head {status}"),
            ToClient::Body(b) => format!("body {}", String::from_utf8_lossy(b)),
            ToClient::End => "end".to_owned(),
            other => format!("{other:?}"),
        })
        .collect()
}

#[test]
fn a_local_answer_is_served_with_its_audit_rows_and_billed_as_an_end() {
    let plane = Plane {
        request: vec![It::Respond(201), It::Body(b"x"), It::End],
        end: vec![It::Usage("tokens", 5), It::Audit("did_it")],
        classes: &["tokens"],
        ..Plane::default()
    };
    let books = Log::default();
    let ran = run(&plane, None, &books).unwrap();
    assert_eq!(statuses(&ran.client), ["head 201", "body x", "end"]);
    assert!(!ran.exhausted && ran.member.is_none());
    assert_eq!(
        *books.0.lock().unwrap(),
        ["audit did_it", "ended End classes=1"]
    );
}

/// OUTPUT-GATE-COVERAGE: a unit whose selection holds an output gate. Its gate allows a window whose output
/// document was stated and refuses one with none (as a gate granted the content that cannot be lent it
/// does); every screen is logged (`None` = no document).
#[derive(Default)]
struct Gated {
    screened: Mutex<Vec<Option<Vec<u8>>>>,
}

impl Effects for Gated {
    fn emit(&self, _: u64, _: &[u8]) {}
    fn screens_output(&self) -> bool {
        true
    }
    fn screen_output<'s>(
        &'s self,
        output: Option<(Arc<str>, busbar_contract::secure::SecureVec)>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), SessionError>> + Send + 's>>
    {
        let stated = output.map(|(_, document)| document.as_slice().to_vec());
        let verdict = match stated {
            Some(_) => Ok(()),
            None => Err(SessionError::HookRefused(crate::refusal::ClientRefusal {
                status: 503,
                code: busbar_plugin_sdk::fail::refused::R_POLICY,
                text: std::borrow::Cow::Borrowed("the output gate is unavailable"),
            })),
        };
        self.screened.lock().unwrap().push(stated);
        Box::pin(std::future::ready(verdict))
    }
}

/// A session with no walk whose effects are `effects`.
fn run_gated(plane: &Plane, effects: &dyn Effects) -> Result<super::Ran, SessionError> {
    let store = Store;
    let resolver = Resolver::new(&store, Some([1; 32]));
    let refusals = CoreRefusals::new();
    let books = Log::default();
    run_session(
        plane,
        &req(),
        b"{}",
        Drive {
            resolver: &resolver,
            members: None,
            send: None,
            protocol: "openai",
            refusals: &refusals,
            effects,
            books: &books,
            carrier: None,
        },
    )
}

/// OUTPUT-GATE-COVERAGE (pm/OUTPUT-GATE-DESIGN.md section 4, fail closed): on a unit whose selection holds an
/// output gate, a plane's local answer (no FORWARD) is content like an upstream's: it reaches the client only
/// through its output gates. One the plane stated no OUTPUT for is refused, and the refusal is the unit's
/// answer.
#[test]
fn gated_unit_local_answer_without_output_never_reaches_the_client() {
    let plane = Plane {
        request: vec![It::Respond(200), It::Body(b"secret"), It::End],
        ..Plane::default()
    };
    let gated = Gated::default();
    let ran = run_gated(&plane, &gated).unwrap();
    assert_eq!(
        *gated.screened.lock().unwrap(),
        [None],
        "the gate screened the local answer"
    );
    assert!(
        !statuses(&ran.client).contains(&"body secret".to_owned()),
        "a refused local answer never reaches the client: {:?}",
        statuses(&ran.client)
    );
    assert_eq!(
        ran.rejected_by_gate,
        Some(busbar_plugin_sdk::fail::refused::R_POLICY)
    );
}

#[test]
fn a_first_window_refusal_lends_the_renderer_the_original_request_with_its_rpc_id() {
    use busbar_plugin_sdk::plane::{tag, RENDER_REFUSAL};
    use busbar_plugin_sdk::records::Records;

    let body = br#"{"jsonrpc":"2.0","id":"call-42","method":"tools/list"}"#;
    let local = Plane {
        request: vec![It::Respond(200), It::Body(b"local answer"), It::End],
        ..Plane::default()
    };
    for plane in [local, forwarding()] {
        let mut walk = Walk {
            queue: VecDeque::from([candidate()]),
            ..Walk::default()
        };
        let ran = run_walked(
            &plane,
            &req(),
            body,
            Drive {
                resolver: &Resolver::new(&Store, Some([1; 32])),
                members: Some(&mut walk),
                send: Some(&mut Far),
                protocol: "mcp",
                refusals: &CoreRefusals::new(),
                effects: &Gated::default(),
                books: &Log::default(),
                carrier: None,
            },
        )
        .unwrap();
        assert_eq!(
            ran.rejected_by_gate,
            Some(busbar_plugin_sdk::fail::refused::R_POLICY)
        );
        let renders = plane.render_log.lock().unwrap();
        let [(what, arg)] = renders.as_slice() else {
            panic!("expected one refusal rendering");
        };
        assert_eq!(*what, RENDER_REFUSAL);
        let mut records = Records::new(arg);
        assert_eq!(records.next().unwrap().unwrap().tag, tag::REFUSAL);
        let lent = records.next().expect("original request body").unwrap();
        assert_eq!((lent.tag, lent.body), (tag::BODY, body.as_slice()));
        assert!(records.next().is_none());
    }
}

/// OUTPUT-GATE-COVERAGE: the session's END answer is screened like every other answer: content it hands the
/// client with no OUTPUT is refused.
#[test]
fn gated_unit_end_answer_body_without_output_never_reaches_the_client() {
    let plane = Plane {
        request: vec![
            It::Respond(200),
            It::Body(b"ok"),
            It::Output(b"{\"text\":\"ok\"}"),
        ],
        end: vec![It::Body(b"late"), It::End],
        ..Plane::default()
    };
    let gated = Gated::default();
    let ran = run_gated(&plane, &gated).unwrap();
    assert_eq!(
        *gated.screened.lock().unwrap(),
        [Some(b"{\"text\":\"ok\"}".to_vec()), None],
        "the local answer, then the END answer's body"
    );
    assert!(
        !statuses(&ran.client).contains(&"body late".to_owned()),
        "{:?}",
        statuses(&ran.client)
    );
    assert!(ran.rejected_by_gate.is_some());
}

/// OUTPUT-GATE-COVERAGE: a local answer with its OUTPUT stated goes out once its gates allowed it; a head and
/// an END alone are core's framing and screen nothing; a unit with no output gate screens nothing.
#[test]
fn gated_unit_local_answer_with_output_is_screened_once_and_served() {
    let plane = Plane {
        request: vec![
            It::Respond(200),
            It::Body(b"fine"),
            It::Output(b"{\"text\":\"fine\"}"),
            It::End,
        ],
        ..Plane::default()
    };
    let gated = Gated::default();
    let ran = run_gated(&plane, &gated).unwrap();
    assert_eq!(
        *gated.screened.lock().unwrap(),
        [Some(b"{\"text\":\"fine\"}".to_vec())]
    );
    assert_eq!(statuses(&ran.client), ["head 200", "body fine", "end"]);
    assert_eq!(ran.rejected_by_gate, None);

    let framing = Plane {
        request: vec![It::Respond(204), It::End],
        ..Plane::default()
    };
    let gated = Gated::default();
    let ran = run_gated(&framing, &gated).unwrap();
    assert!(gated.screened.lock().unwrap().is_empty());
    assert_eq!(statuses(&ran.client), ["head 204", "end"]);
}

/// OUTPUT-GATE-COVERAGE: a plane that hands out content its OUTPUT does not state (an image, audio) says so
/// (OUTPUT_UNREAD), and core refuses the window whatever OUTPUT it stated: the gates are shown no document.
#[test]
fn gated_unit_content_the_plane_says_it_did_not_state_is_refused() {
    let plane = Plane {
        request: vec![
            It::Respond(200),
            It::Body(b"pixels"),
            It::Output(b"{\"text\":\"\"}"),
            It::Unread,
            It::End,
        ],
        ..Plane::default()
    };
    let gated = Gated::default();
    let ran = run_gated(&plane, &gated).unwrap();
    assert_eq!(*gated.screened.lock().unwrap(), [None]);
    assert!(!statuses(&ran.client).contains(&"body pixels".to_owned()));
    assert!(ran.rejected_by_gate.is_some());
}

/// RED (ADMIN-API-1.6 §3.5, `records.user` on the MIN-3 path): the end user the plane projected (PJ_END_USER on
/// its request answer) reaches the unit's books once, before the session ends; a plane that states none tells
/// the books nothing.
#[test]
fn the_end_user_a_plane_projects_reaches_the_books() {
    let stated = Plane {
        request: vec![
            It::Fact(busbar_plugin_sdk::fail::fact::PJ_END_USER, "u-1"),
            It::Respond(200),
            It::End,
        ],
        ..Plane::default()
    };
    let books = Log::default();
    run(&stated, None, &books).unwrap();
    assert_eq!(
        *books.0.lock().unwrap(),
        ["user u-1", "ended End classes=0"]
    );

    let silent = Plane {
        request: vec![It::Respond(200), It::End],
        ..Plane::default()
    };
    let books = Log::default();
    run(&silent, None, &books).unwrap();
    assert_eq!(*books.0.lock().unwrap(), ["ended End classes=0"]);
}

/// FK-LABEL-FACTS (D_FACT_KEY, docs/plugin-interface-1.6-growth.md): the label facts of the
/// plane's request answer reach the session's [`super::Ran`] under the names the plane declared,
/// in the order stated, so the unit's request-log record can carry them as `attr.<name>`. A fact
/// whose key is not declared FK_LABEL is not one, and a label stated twice keeps its first value.
#[test]
fn the_request_answers_label_facts_reach_the_units_record() {
    use busbar_plugin_sdk::plane::{FK_LABEL, FK_TEXT};
    use busbar_ports::FactVal;
    let plane = Plane {
        fact_keys: vec![
            (0x300, FK_TEXT | FK_LABEL, "ingress".into()),
            (0x301, FK_TEXT, "unlabelled".into()),
            (0x302, FK_TEXT | FK_LABEL, "op".into()),
        ],
        request: vec![
            It::Fact(0x302, "chat"),
            It::Fact(0x301, "kept-out"),
            It::Fact(0x300, "anthropic"),
            It::Fact(0x302, "second"),
            It::Respond(200),
            It::End,
        ],
        ..Plane::default()
    };
    let books = Log::default();
    let ran = run(&plane, None, &books).unwrap();
    assert_eq!(
        ran.labels,
        vec![
            (Box::<str>::from("op"), FactVal::Text("chat".into())),
            (
                Box::<str>::from("ingress"),
                FactVal::Text("anthropic".into())
            ),
        ]
    );

    let unlabelled = Plane {
        request: vec![It::Fact(0x300, "anthropic"), It::Respond(200), It::End],
        ..Plane::default()
    };
    let ran = run(&unlabelled, None, &Log::default()).unwrap();
    assert!(
        ran.labels.is_empty(),
        "a plane that declares no label fact has none"
    );
}

#[test]
fn a_forwarded_session_is_walked_fed_and_ended_and_the_member_that_served_is_named() {
    let plane = forwarding();
    let mut walk = Walk {
        queue: VecDeque::from([candidate()]),
        ..Walk::default()
    };
    let books = Log::default();
    let ran = run(&plane, Some(&mut walk), &books).unwrap();
    assert_eq!(statuses(&ran.client), ["head 200", "body hi", "end"]);
    assert_eq!(ran.member.as_deref(), Some("m1"));
    assert_eq!(ran.attempts, 1);
    assert_eq!(walk.served, ["m1"]);
}

#[test]
fn an_ordinary_walks_audit_rows_are_booked_on_the_sessions_books_once_each() {
    // WALK-TAKE-DROPS-AUDIT: the plane states AUDIT rows on every answer of an ordinary walk (the attempt's
    // `upstream` answer and its answers to the far end's HEAD, BODY and END). Each goes on the session's books
    // (the Drive's, the resolver carries none), once, in the order stated.
    let plane = Plane {
        upstream: Mutex::new(VecDeque::from([vec![
            It::UpMethod("POST"),
            It::UpPath("/p"),
            It::UpEnd,
            It::Audit("upstream_stated"),
        ]])),
        pieces: Mutex::new(VecDeque::from([
            vec![It::Respond(200), It::Audit("head_stated")],
            vec![It::Body(b"hi"), It::Audit("body_stated")],
            vec![It::End, It::Audit("end_stated")],
        ])),
        ..forwarding()
    };
    let mut walk = Walk {
        queue: VecDeque::from([candidate()]),
        ..Walk::default()
    };
    let books = Log::default();
    let ran = run(&plane, Some(&mut walk), &books).unwrap();
    assert_eq!(statuses(&ran.client), ["head 200", "body hi", "end"]);
    assert_eq!(ran.attempts, 1);
    assert_eq!(walk.served, ["m1"]);
    let audits: Vec<String> = books
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|line| line.starts_with("audit "))
        .cloned()
        .collect();
    assert_eq!(
        audits,
        [
            "audit upstream_stated",
            "audit head_stated",
            "audit body_stated",
            "audit end_stated",
        ],
        "every row the walk's answers stated, booked exactly once"
    );
}

#[test]
fn a_failed_over_attempts_audit_rows_are_booked_once_beside_the_serving_attempts() {
    // WALK-TAKE-DROPS-AUDIT: the first member's attempt fails (ATT_RETRY on the far end's HEAD) and the walk
    // moves to the second, which serves. The rows the failed attempt's answers stated are booked as much as
    // the served one's: one each, in the order stated.
    let plane = Plane {
        upstream: Mutex::new(VecDeque::from([
            vec![
                It::UpMethod("POST"),
                It::UpPath("/p"),
                It::UpEnd,
                It::Audit("first_upstream"),
            ],
            vec![
                It::UpMethod("POST"),
                It::UpPath("/p"),
                It::UpEnd,
                It::Audit("second_upstream"),
            ],
        ])),
        pieces: Mutex::new(VecDeque::from([
            vec![
                It::Attempt(busbar_plugin_sdk::plane::ATT_RETRY),
                It::Audit("first_failed"),
            ],
            vec![It::Respond(200)],
            vec![It::Body(b"hi")],
            vec![It::End, It::Audit("second_end")],
        ])),
        ..forwarding()
    };
    let mut walk = Walk {
        queue: VecDeque::from([
            candidate(),
            Candidate {
                upstream: "m2".into(),
                ..candidate()
            },
        ]),
        ..Walk::default()
    };
    let books = Log::default();
    let ran = run(&plane, Some(&mut walk), &books).unwrap();
    assert_eq!(statuses(&ran.client), ["head 200", "body hi", "end"]);
    assert_eq!(ran.attempts, 2);
    assert_eq!(walk.failed, 1);
    assert_eq!(walk.served, ["m2"]);
    let audits: Vec<String> = books
        .0
        .lock()
        .unwrap()
        .iter()
        .filter(|line| line.starts_with("audit "))
        .cloned()
        .collect();
    assert_eq!(
        audits,
        [
            "audit first_upstream",
            "audit first_failed",
            "audit second_upstream",
            "audit second_end",
        ],
        "the failed attempt's rows and the served attempt's, each booked exactly once"
    );
}

#[test]
fn intents_resolve_before_the_forward_is_walked() {
    let plane = Plane {
        request: vec![It::Lookup(b"k")],
        ..forwarding()
    };
    // The P_LOOKUP answer is the deferred FORWARD; the pieces after it feed the reply.
    let mut pieces = plane.pieces.lock().unwrap();
    pieces.push_front(vec![It::Forward, It::Want(W_MEMBER, "m")]);
    drop(pieces);
    let mut walk = Walk {
        queue: VecDeque::from([candidate()]),
        ..Walk::default()
    };
    let ran = run(&plane, Some(&mut walk), &Log::default()).unwrap();
    let log = plane.piece_log.lock().unwrap().clone();
    assert_eq!((log[0].0, log[0].2), (FROM_CORE, P_LOOKUP));
    assert_eq!(statuses(&ran.client), ["head 200", "body hi", "end"]);
}

#[test]
fn intents_a_plane_states_on_the_upstream_reply_are_resolved_before_the_reply_goes_on() {
    use busbar_plugin_sdk::plane::{FROM_UPSTREAM, P_BODY, P_END, P_HEAD};
    let plane = forwarding();
    // The plane reads a record before it writes the client's head (a pinned agent's trust check, say): its
    // answer to the far end's HEAD states only the read; the head comes on the answer to the read's result.
    *plane.pieces.lock().unwrap() = VecDeque::from([
        vec![It::Lookup(b"card")],
        vec![It::Respond(200)],
        vec![It::Body(b"hi")],
        vec![It::End],
    ]);
    let mut walk = Walk {
        queue: VecDeque::from([candidate()]),
        ..Walk::default()
    };
    let ran = run(&plane, Some(&mut walk), &Log::default()).unwrap();
    let log: Vec<(u32, u32)> = plane
        .piece_log
        .lock()
        .unwrap()
        .iter()
        .map(|(from, _, flags, _)| (*from, *flags))
        .collect();
    assert_eq!(
        log,
        [
            (FROM_UPSTREAM, P_HEAD),
            (FROM_CORE, P_LOOKUP),
            (FROM_UPSTREAM, P_BODY),
            (FROM_UPSTREAM, P_END),
        ]
    );
    assert_eq!(statuses(&ran.client), ["head 200", "body hi", "end"]);
    assert_eq!(walk.served, ["m1"]);
}

#[test]
fn an_exhausted_walk_tells_the_plane_and_serves_what_it_renders_else_cores_refusal() {
    let rendered = Plane {
        request: vec![It::Forward],
        pieces: Mutex::new(VecDeque::from([vec![
            It::Respond(503),
            It::Body(b"plane words"),
            It::End,
        ]])),
        ..Plane::default()
    };
    let ran = run(&rendered, Some(&mut Walk::default()), &Log::default()).unwrap();
    assert!(ran.exhausted);
    let log = rendered.piece_log.lock().unwrap().clone();
    assert_eq!((log[0].0, log[0].2), (FROM_CORE, P_EXHAUSTED));
    assert_eq!(
        statuses(&ran.client),
        ["head 503", "body plane words", "end"]
    );

    let silent = Plane {
        request: vec![It::Forward],
        ..Plane::default()
    };
    let ran = run(&silent, Some(&mut Walk::default()), &Log::default()).unwrap();
    assert!(ran.exhausted);
    let items = statuses(&ran.client);
    assert!(
        items[0].starts_with("head 5"),
        "core's own refusal: {items:?}"
    );
    assert_eq!(items.last().map(String::as_str), Some("end"));
}

/// PROOF-093-C row 154 (the piece half of far_end_tests'
/// `a_walk_that_exhausted_with_nothing_sent_names_why_on_its_refused_piece`): the P_EXHAUSTED piece is the
/// REFUSAL and, when the walk states why nothing was sent, one FACT(FACT_UNSENT) naming that class after it;
/// a walk that states none hands the REFUSAL alone. The client's answer is the same either way.
#[test]
fn an_exhausted_piece_names_why_nothing_was_sent() {
    use busbar_plugin_sdk::fail::fact::FACT_UNSENT;
    use busbar_plugin_sdk::fail::unsent::UN_AUTH_FAILED;
    use busbar_plugin_sdk::records::{FactRec, Records};
    let piece = |unsent: Option<u32>| {
        let plane = Plane {
            request: vec![It::Forward],
            ..Plane::default()
        };
        let mut walk = Walk {
            unsent,
            ..Walk::default()
        };
        let ran = run(&plane, Some(&mut walk), &Log::default()).unwrap();
        assert!(ran.exhausted);
        let log = plane.piece_log.lock().unwrap().clone();
        assert_eq!((log[0].0, log[0].2), (FROM_CORE, P_EXHAUSTED));
        let records: Vec<(u16, Vec<u8>)> = Records::new(&log[0].3)
            .map(|rec| {
                let rec = rec.expect("a well-framed piece");
                (rec.tag, rec.body.to_vec())
            })
            .collect();
        (records, statuses(&ran.client))
    };
    let (named, named_client) = piece(Some(UN_AUTH_FAILED));
    let (plain, plain_client) = piece(None);
    assert_eq!(plain.len(), 1, "no class stated: the REFUSAL alone");
    assert_eq!(plain[0].0, busbar_plugin_sdk::plane::tag::REFUSAL);
    assert_eq!(named.len(), 2, "{named:?}");
    assert_eq!(named[0], plain[0], "the REFUSAL is unchanged");
    assert_eq!(named[1].0, busbar_plugin_sdk::records::tag::FACT);
    let fact = busbar_plugin_sdk::records::Rec {
        tag: named[1].0,
        body: &named[1].1,
    }
    .pod::<FactRec>()
    .expect("FactRec");
    assert_eq!(
        (fact.key, fact.value),
        (FACT_UNSENT, u64::from(UN_AUTH_FAILED))
    );
    assert_eq!(
        named_client, plain_client,
        "the client's answer is the same"
    );
}

/// A record host whose WORK opens: each it is asked is counted, and answered live with its reference. Its
/// records answer as [`Store`]'s.
#[derive(Default)]
struct Opens(std::sync::atomic::AtomicUsize);

impl IntentHost for Opens {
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
    fn work<'a>(
        &'a self,
        _: &'a crate::plane_driver::port_intents::WorkIntent<'a>,
    ) -> BoxFut<'a, WorkOutcome<'a>> {
        self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Box::pin(std::future::ready(WorkOutcome {
            status: 0,
            state: busbar_plugin_sdk::plane::WORK_LIVE,
            reference: "ref-1".into(),
            target: "/runs/1".into(),
        }))
    }
    fn push<'a>(&'a self, _: u64, _: &'a [u8]) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn signal(&self, _: &[u8], _: Option<[u8; 32]>) {}
}

/// [`run`] with its intents resolved by `host`.
fn run_on(
    plane: &Plane,
    walk: &mut Walk,
    host: &dyn IntentHost,
) -> Result<super::Ran, SessionError> {
    let resolver = Resolver::new(host, Some([1; 32]));
    let refusals = CoreRefusals::new();
    let mut far = Far;
    run_walked(
        plane,
        &req(),
        b"{}",
        Drive {
            resolver: &resolver,
            members: Some(walk),
            send: Some(&mut far),
            protocol: "openai",
            refusals: &refusals,
            effects: &Quiet,
            books: &Log::default(),
            carrier: None,
        },
    )
}

/// A FORWARD that carries its one WORK_OPEN (ruling XD-REC259 (a), 2A-move + 2A-sec).
fn forwarding_work() -> Plane {
    let plane = Plane {
        request: vec![It::WorkOpen, It::Forward, It::Want(W_MEMBER, "m")],
        ..Plane::default()
    };
    *plane.upstream.lock().unwrap() =
        VecDeque::from([vec![It::UpMethod("POST"), It::UpPath("/p"), It::UpEnd]]);
    plane
}

/// Ruling XD-REC259 (a): the WORK_OPEN a FORWARD carries is made before the walk, once, and its answer (P_WORK) is
/// the first piece the plane is handed: before any `upstream` encodes the paid send. The walk then serves.
#[test]
fn a_forwards_work_is_answered_before_the_first_upstream() {
    use busbar_plugin_sdk::plane::P_WORK;
    let plane = forwarding_work();
    *plane.pieces.lock().unwrap() = VecDeque::from([
        Vec::new(),
        vec![It::Respond(200)],
        vec![It::Body(b"hi")],
        vec![It::End],
    ]);
    let host = Opens::default();
    let mut walk = Walk {
        queue: [candidate()].into(),
        ..Walk::default()
    };
    let ran = run_on(&plane, &mut walk, &host).unwrap();
    assert_eq!(
        host.0.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "the work is made once"
    );
    let log = plane.piece_log.lock().unwrap().clone();
    assert_eq!((log[0].0, log[0].2), (FROM_CORE, P_WORK), "{log:?}");
    assert_eq!(
        *plane.upstream_after.lock().unwrap(),
        [1],
        "one upstream, after the P_WORK alone"
    );
    assert_eq!(walk.served, ["m1"]);
    assert!(!ran.exhausted);
}

/// 2A-sec ruling XD-REC259 c2: core dials nothing for a FORWARD whose WORK_OPEN it refused (core decides, never the
/// plane's decline): no `upstream` is asked, no member is picked or dialled, and the walk ends unsent on the
/// work's own refusal code, told to the plane once (P_EXHAUSTED).
#[test]
fn a_forward_whose_work_core_refused_dials_nothing_and_ends_on_the_works_refusal() {
    use busbar_plugin_sdk::fail::refused::R_UNSUPPORTED;
    use busbar_plugin_sdk::plane::P_WORK;
    let plane = forwarding_work();
    // `Store` refuses every WORK (`WorkOutcome::unsupported`).
    let mut walk = Walk {
        queue: [candidate()].into(),
        ..Walk::default()
    };
    let ran = run_on(&plane, &mut walk, &Store).unwrap();
    let log = plane.piece_log.lock().unwrap().clone();
    let flags: Vec<u32> = log.iter().map(|piece| piece.2).collect();
    assert_eq!(flags, [P_WORK, P_EXHAUSTED], "{log:?}");
    assert!(
        plane.upstream_after.lock().unwrap().is_empty(),
        "no upstream was encoded"
    );
    assert_eq!(walk.queue.len(), 1, "no member was picked");
    assert!(walk.served.is_empty());
    assert!(ran.exhausted);
    assert_eq!(ran.walk_refusal, Some(R_UNSUPPORTED), "the work's refusal");
}

/// 2A-sec XD-REC259 n1: a WORK_OPEN core refused alone, then a deferred FORWARD (stated in the plane's answer to that
/// refusal, a piece(FROM_CORE)), is still a FORWARD whose WORK_OPEN core refused: no `upstream` is asked, no member is
/// picked or dialled, and the session ends as an exhausted walk on the work's own refusal code (P_EXHAUSTED).
#[test]
fn a_deferred_forward_after_a_work_core_refused_alone_dials_nothing_and_ends_on_the_works_refusal()
{
    use busbar_plugin_sdk::fail::refused::R_UNSUPPORTED;
    use busbar_plugin_sdk::plane::{FROM_UPSTREAM, P_WORK};
    // The request answer carries the WORK_OPEN alone; the plane states its FORWARD in its answer to P_WORK.
    let plane = Plane {
        request: vec![It::WorkOpen],
        ..Plane::default()
    };
    *plane.pieces.lock().unwrap() = VecDeque::from([
        vec![It::Forward, It::Want(W_MEMBER, "m")],
        vec![It::Respond(200)],
        vec![It::Body(b"hi")],
        vec![It::End],
    ]);
    *plane.upstream.lock().unwrap() =
        VecDeque::from([vec![It::UpMethod("POST"), It::UpPath("/p"), It::UpEnd]]);
    // `Store` refuses every WORK (`WorkOutcome::unsupported`).
    let mut walk = Walk {
        queue: [candidate()].into(),
        ..Walk::default()
    };
    let ran = run_on(&plane, &mut walk, &Store).unwrap();
    let log = plane.piece_log.lock().unwrap().clone();
    assert!(
        plane.upstream_after.lock().unwrap().is_empty(),
        "no upstream was encoded: {log:?}"
    );
    assert!(walk.served.is_empty(), "no member was dialled");
    assert_eq!(walk.queue.len(), 1, "no member was picked");
    assert!(
        log.iter().all(|piece| piece.0 != FROM_UPSTREAM),
        "nothing came back from a far end: {log:?}"
    );
    assert_eq!((log[0].0, log[0].2), (FROM_CORE, P_WORK), "{log:?}");
    assert_eq!(
        log.iter().filter(|piece| piece.2 == P_EXHAUSTED).count(),
        1,
        "the walk's end is told once: {log:?}"
    );
    assert!(ran.exhausted);
    assert_eq!(ran.walk_refusal, Some(R_UNSUPPORTED), "the work's refusal");
}

/// 2A-sec XD-REC259 n1b (the shipped flow): a WORK_OPEN core refused alone, whose plane then answers the client its
/// own refusal and never states a FORWARD, keeps its one response: no FORWARD was dropped, so the session is no
/// exhausted walk: no P_EXHAUSTED, no core rendering after the plane's answer.
#[test]
fn a_work_core_refused_alone_whose_plane_answers_its_own_refusal_keeps_its_one_response() {
    use busbar_plugin_sdk::plane::P_WORK;
    let plane = Plane {
        request: vec![It::WorkOpen],
        ..Plane::default()
    };
    *plane.pieces.lock().unwrap() =
        VecDeque::from([vec![It::Respond(409), It::Body(b"refused"), It::End]]);
    // `Store` refuses every WORK (`WorkOutcome::unsupported`).
    let mut walk = Walk {
        queue: [candidate()].into(),
        ..Walk::default()
    };
    let ran = run_on(&plane, &mut walk, &Store).unwrap();
    let log = plane.piece_log.lock().unwrap().clone();
    assert!(
        log.iter().all(|piece| piece.2 != P_EXHAUSTED),
        "no P_EXHAUSTED: {log:?}"
    );
    assert_eq!(
        statuses(&ran.client),
        ["head 409", "body refused", "end"],
        "the plane's one response, and nothing of core's after it"
    );
    let flags: Vec<u32> = log.iter().map(|piece| piece.2).collect();
    assert_eq!(flags, [P_WORK], "{log:?}");
    assert!(!ran.exhausted);
    assert_eq!(ran.walk_refusal, None);
    assert!(plane.upstream_after.lock().unwrap().is_empty());
    assert!(walk.served.is_empty());
}

/// Ruling XD-REC259 (a), 2A-sec: the WORK_OPEN a FORWARD carries is held until the request is admitted, so a hook
/// that refuses the walk leaves no work made: the hook's refusal is the caller's, no `upstream` is asked and nothing
/// is dialled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hook_refusal_leaves_a_forwards_work_unmade() {
    use crate::config::{PromptAccess, UserAccess};
    use crate::plane_driver::hooks::{CandidateFacts, Constraint};
    use crate::plane_driver::port_hooks::tests::{configured, Fixture};
    use crate::plane_driver::port_hooks::Invocation;
    use crate::plane_driver::port_upstream::Wants;
    use busbar_contract::kept::Text;
    use busbar_plugin_sdk::kinds::hook::hook as abi;
    use busbar_ports::hook::{HookAnswer, HookCall, HookPort, HookView};
    use busbar_ports::CallCx;

    struct Rejects;
    impl HookPort for Rejects {
        fn points(&self) -> u32 {
            1 << abi::POINT_ROUTE
        }
        fn facts(&self) -> u64 {
            0
        }
        fn on<'a>(&'a self, _: CallCx, _: u32, _: &'a HookView<'a>) -> HookCall<'a> {
            HookCall::Done(Ok(HookAnswer {
                verb: abi::VERB_REJECT,
                reject_status: Some(409),
                order: Vec::new(),
                restrict: Vec::new(),
                message: None,
                rewrite: None,
            }))
        }
    }
    struct Hooked {
        invocation: Invocation,
        context: crate::host_services::InvocationContext,
    }
    impl Effects for Hooked {
        fn hooks(&self) -> Option<&Invocation> {
            Some(&self.invocation)
        }
        fn invocation(&self) -> Option<&crate::host_services::InvocationContext> {
            Some(&self.context)
        }
        fn emit(&self, _: u64, _: &[u8]) {}
    }
    /// The pool walk the hook is shown: one member.
    struct Scoped(VecDeque<Candidate>);
    impl Members for Scoped {
        fn hook_scope(&mut self, _: &Wants) -> Option<crate::plane_driver::RoutedScope> {
            Some(crate::plane_driver::RoutedScope {
                member_set: Text::fixed("pool"),
                container: Text::EMPTY,
            })
        }
        fn hook_candidates(
            &mut self,
            _: &Wants,
            _: crate::hooks::RequestedSignals,
            each: &mut dyn FnMut(CandidateFacts, &Text),
        ) -> bool {
            each(CandidateFacts::default(), &Text::fixed("lane-0"));
            true
        }
        fn hook_constrain(&mut self, _: &Wants, _: Constraint) -> bool {
            true
        }
        async fn next(&mut self, _: &Wants) -> Option<Candidate> {
            self.0.pop_front()
        }
        fn declined(&mut self, _: &Candidate) {}
        fn failed(&mut self, _: &Candidate, _: &Failure) {}
        fn served(&mut self, _: &Candidate) {}
    }

    let fixture = Fixture::new();
    let mut selected = fixture.selected.clone();
    selected.gates = vec![configured(
        Arc::new(Rejects),
        PromptAccess::No,
        UserAccess::No,
    )]
    .into();
    let context = fixture.context.clone();
    let governance = gov_state().await;
    let (refused, made, upstreams, picked) = tokio::task::spawn_blocking(move || {
        let effects = Hooked {
            invocation: Invocation {
                binder: bindings(&selected, governance),
                principal: None,
                now_s: 1,
                classes: Arc::default(),
                journal: None,
                unit: UnitKey::new(7),
                records: None,
            },
            context,
        };
        let plane = forwarding_work();
        let host = Opens::default();
        let resolver = Resolver::new(&host, Some([1; 32]));
        let refusals = CoreRefusals::new();
        let books = Log::default();
        let mut walk = Scoped(VecDeque::from([candidate()]));
        let mut far = Far;
        let result = run_walked(
            &plane,
            &req(),
            b"{}",
            Drive {
                resolver: &resolver,
                members: Some(&mut walk),
                send: Some(&mut far),
                protocol: "openai",
                refusals: &refusals,
                effects: &effects,
                books: &books,
                carrier: None,
            },
        );
        let refused =
            matches!(&result, Err(SessionError::HookRefused(refusal)) if refusal.status == 409);
        let made = host.0.load(std::sync::atomic::Ordering::SeqCst);
        let upstreams = plane.upstream_after.lock().unwrap().len();
        (refused, made, upstreams, walk.0.is_empty())
    })
    .await
    .unwrap();
    assert!(refused, "the hook's refusal is the caller's");
    assert_eq!(made, 0, "no work is made for a refused request");
    assert_eq!(upstreams, 0, "no upstream was encoded");
    assert!(!picked, "no member was picked");
}

#[test]
fn a_forward_with_no_upstream_to_walk_is_not_driven() {
    let plane = forwarding();
    let err = run(&plane, None, &Log::default()).unwrap_err();
    assert!(matches!(err, SessionError::NotDriven));
}

/// The effects of a request a credential core issued for one member of the route's walk kind admitted
/// (`Effects::issued_member`); `None`: a principal's request.
struct Issued(Option<&'static str>);

impl Effects for Issued {
    fn issued_member(&self) -> Option<&str> {
        self.0
    }
    fn emit(&self, _: u64, _: &[u8]) {}
}

/// A far end that counts its dials.
#[derive(Default)]
struct CountingFar(usize);

impl UpSend for CountingFar {
    type Rest<'a> = Whole;

    async fn open<'a>(
        &'a mut self,
        _: &'a Candidate,
        _: crate::plane_driver::port_session::UpExchange,
    ) -> Result<UpOpen<Whole>, SendFailed> {
        self.0 += 1;
        Ok(UpReply {
            status: 200,
            headers: Vec::new(),
            body: b"ok".to_vec(),
        }
        .opened())
    }
}

/// A session whose plane FORWARDs naming `member` (W_MEMBER; `None`: it names none), driven under `issued`; the
/// answer, the dials the far end took, and the pieces the plane was fed.
fn run_issued(
    member: Option<&'static str>,
    issued: &Issued,
) -> (Result<super::Ran, SessionError>, usize, usize, Vec<String>) {
    use busbar_plugin_sdk::plane::W_MEMBER;
    let mut plane = forwarding();
    plane.request = match member {
        Some(member) => vec![It::Forward, It::Want(W_MEMBER, member)],
        None => vec![It::Forward],
    };
    let mut walk = Walk {
        queue: VecDeque::from([candidate()]),
        ..Walk::default()
    };
    let store = Store;
    let resolver = Resolver::new(&store, Some([1; 32]));
    let refusals = CoreRefusals::new();
    let books = Log::default();
    let mut far = CountingFar::default();
    let ran = run_walked(
        &plane,
        &req(),
        b"{}",
        Drive {
            resolver: &resolver,
            members: Some(&mut walk),
            send: Some(&mut far),
            protocol: "openai",
            refusals: &refusals,
            effects: issued,
            books: &books,
            carrier: None,
        },
    );
    let fed = plane.piece_log.lock().unwrap().len();
    (ran, far.0, fed, walk.served)
}

#[test]
fn a_credential_issued_for_a_member_serves_a_request_that_walks_that_member() {
    let (ran, dials, fed, served) = run_issued(Some("room-1"), &Issued(Some("room-1")));
    let ran = ran.expect("the member it was issued for is served");
    assert_eq!(statuses(&ran.client), ["head 200", "body hi", "end"]);
    assert_eq!(dials, 1);
    assert!(fed > 0);
    assert_eq!(served, ["m1"]);
}

#[test]
fn a_credential_issued_for_one_member_never_walks_another_of_its_kind() {
    use busbar_plugin_sdk::fail::refused::R_BAD_CREDENTIAL;
    // Issued for `room-1`; the request names `room-2` of the same kind: the one 401 a credential issued for
    // another resource gets, before the walk is taken: no dial, no upstream byte, no member served.
    let (ran, dials, fed, served) = run_issued(Some("room-2"), &Issued(Some("room-1")));
    assert!(
        matches!(ran, Err(SessionError::CoreRefused(code)) if code == R_BAD_CREDENTIAL),
        "{ran:?}"
    );
    assert_eq!(dials, 0, "no member was dialled");
    assert_eq!(fed, 0, "the plane was fed no upstream piece");
    assert!(served.is_empty());
    // A FORWARD that names no member walks the registration default, which is not the member it was issued for.
    let (ran, dials, fed, _) = run_issued(None, &Issued(Some("room-1")));
    assert!(
        matches!(ran, Err(SessionError::CoreRefused(code)) if code == R_BAD_CREDENTIAL),
        "{ran:?}"
    );
    assert_eq!((dials, fed), (0, 0));
}

#[test]
fn a_principals_request_walks_whatever_member_it_names() {
    // No issued credential admitted it: its walk is judged by its grants as before, never by this check.
    let (ran, dials, _, served) = run_issued(Some("room-2"), &Issued(None));
    ran.expect("a principal's walk is untouched");
    assert_eq!(dials, 1);
    assert_eq!(served, ["m1"]);
}

#[test]
fn the_issued_member_bound_reaches_the_walk_through_every_wrapper() {
    // Buffered, Metered and Observed forward it; a wrapper that dropped it would let any member be walked.
    let issued = Issued(Some("room-1"));
    let buffered = crate::plane_driver::port_session::Buffered::new(&issued);
    assert_eq!(buffered.issued_member(), Some("room-1"));
    let books = Log::default();
    let metered = super::Metered {
        inner: &buffered,
        books: &books,
        taken: Mutex::new(None),
        cut: std::sync::atomic::AtomicBool::new(false),
    };
    assert_eq!(metered.issued_member(), Some("room-1"));
}

#[test]
fn a_plane_fault_after_the_session_began_is_billed_as_failed() {
    let plane = Plane {
        request: vec![It::Lookup(b"k")],
        fault_pieces: true,
        ..Plane::default()
    };
    let books = Log::default();
    let err = run(&plane, None, &books).unwrap_err();
    assert!(matches!(err, SessionError::Port(_)));
    assert_eq!(*books.0.lock().unwrap(), ["ended Failed classes=0"]);
}

/// A ticket store that records who asked and denies.
#[derive(Default)]
struct Press {
    asked: Mutex<Vec<(String, String, String, String)>>,
}

impl Tickets for Press {
    fn mint<'a>(
        &'a self,
        _: &'a Caller<'_>,
        _: TicketMint<'a>,
    ) -> BoxFut<'a, Result<(Box<str>, u64), RecordsDenied>> {
        Box::pin(async { Err(RecordsDenied::Unavailable) })
    }

    fn is_ticket(&self, credential: &str) -> bool {
        credential.starts_with("bbt1.")
    }

    fn admit<'a>(
        &'a self,
        plane: &'a Caller<'_>,
        audience: &'a str,
        credential: &'a str,
        _: u64,
    ) -> BoxFut<'a, Result<TicketAdmitted, TicketDenied>> {
        self.asked.lock().unwrap().push((
            plane.plugin.into(),
            plane.name.into(),
            audience.into(),
            credential.into(),
        ));
        Box::pin(async { Err(TicketDenied::Expired) })
    }
}

#[tokio::test]
async fn the_ticket_gate_asks_the_ticket_store_as_the_plane_instance() {
    let press = Arc::new(Press::default());
    let gate = TicketGate::new(
        Arc::clone(&press) as Arc<dyn Tickets>,
        Namespace {
            plugin: "plane-a".into(),
            name: "front".into(),
            instance: 3,
            slot: 0,
        },
    );
    assert!(gate.is_ticket("bbt1.abc"));
    assert!(!gate.is_ticket("sk-123"));
    let denied = gate.admit("aud", "bbt1.abc", 100).await;
    assert!(matches!(denied, Err(TicketDenied::Expired)));
    assert_eq!(
        *press.asked.lock().unwrap(),
        vec![(
            "plane-a".to_owned(),
            "front".to_owned(),
            "aud".to_owned(),
            "bbt1.abc".to_owned()
        )]
    );
}

#[derive(Default)]
struct Seam(Mutex<Vec<String>>);

impl MoneySeam for Seam {
    fn checkpoint(&self, _: &UnitCtx, _: &[UnitCount]) -> Checkpoint {
        self.0.lock().unwrap().push("checkpoint".into());
        Checkpoint::Continue
    }
    fn cancelled(&self, _: &UnitCtx, bill: &CancelBill) {
        self.0
            .lock()
            .unwrap()
            .push(format!("cancelled {:?}", bill.cause));
    }
    fn finished(&self, _: &UnitCtx) {
        self.0.lock().unwrap().push("finished".into());
    }
    fn abandoned(&self, _: &UnitCtx, _: Ended) {}
}

#[derive(Default)]
struct Audits(Mutex<Vec<(String, String)>>);

impl AuditSink for Audits {
    fn record(&self, action: &str, _: &str, _: &'static str, principal: &str) {
        self.0
            .lock()
            .unwrap()
            .push((action.into(), principal.into()));
    }
}

#[test]
fn the_unit_books_post_the_end_through_the_unit_and_write_audit_rows_under_the_principal() {
    let seam = Arc::new(Seam::default());
    let audits = Arc::new(Audits::default());
    let money = PortMoney::new(
        Arc::clone(&seam) as Arc<dyn MoneySeam>,
        Arc::from(vec!["tokens".to_string()]),
        Arc::clone(&audits) as Arc<dyn AuditSink>,
    );
    let ctx = UnitCtx {
        call: busbar_contract::caps::CallId::UNBOUND,
        key: UnitKey::new(9),
        origin: OriginKind::Client,
        session: None,
        generation: Generation::FIRST,
        admin_listener: false,
        kernel_verb_only: false,
    };
    let books = UnitBooks::new(&money, &ctx, Some("alice"));
    let mut usage = SessionUsage::declaring(&["tokens"]);
    usage.ledger("tokens", 4_000_000).unwrap();
    books.audit(&AuditRow {
        verdict: AUDIT_APPLIED,
        action: "act".into(),
        resource: "res".into(),
    });
    books.ended(Ending::End, &usage);
    assert_eq!(
        *audits.0.lock().unwrap(),
        vec![("act".to_owned(), "alice".to_owned())]
    );
    assert_eq!(*seam.0.lock().unwrap(), ["checkpoint", "finished"]);
    books.ended(
        Ending::Cancel {
            cause: ReasonCode::PlanePanic,
            far_end_answered: false,
            streamed: false,
        },
        &usage,
    );
    assert!(seam
        .0
        .lock()
        .unwrap()
        .last()
        .unwrap()
        .starts_with("cancelled"));
}

/// A unit served under a plane, member `b`: what the books passed on, in order.
#[derive(Default)]
struct Laned(Mutex<Vec<String>>);

impl MoneySeam for Laned {
    fn checkpoint(&self, _: &UnitCtx, units: &[UnitCount]) -> Checkpoint {
        let counts: Vec<(u32, u64)> = units.iter().map(|u| (u.class, u.amount)).collect();
        self.0
            .lock()
            .unwrap()
            .push(format!("checkpoint {counts:?}"));
        Checkpoint::Continue
    }
    fn cancelled(&self, _: &UnitCtx, bill: &CancelBill) {
        self.0
            .lock()
            .unwrap()
            .push(format!("cancelled {:?}", bill.cause));
    }
    fn finished(&self, _: &UnitCtx) {
        self.0.lock().unwrap().push("finished".into());
    }
    fn unread(&self, _: &UnitCtx, reason: ReasonCode) -> bool {
        self.0.lock().unwrap().push(format!("unread {reason:?}"));
        true
    }
    fn lane(&self, _: &UnitCtx) -> Option<String> {
        Some(format!("plane-a{}b", crate::governance::PLANE_LANE_SEP))
    }
    fn abandoned(&self, _: &UnitCtx, _: Ended) {}
}

/// Every audit row as `action resource outcome`.
#[derive(Default)]
struct Rows(Mutex<Vec<String>>);

impl AuditSink for Rows {
    fn record(&self, action: &str, resource: &str, outcome: &'static str, _: &str) {
        self.0
            .lock()
            .unwrap()
            .push(format!("{action} {resource} {outcome}"));
    }
}

/// One local-answer session whose request answer states `tokens` 5 (declared) and whose end answer
/// states `end`, over the production unit books: what the seam took and what was audited.
fn undeclared_session(
    end: Vec<It>,
) -> (Result<super::Ran, SessionError>, Vec<String>, Vec<String>) {
    undeclared_session_of(
        vec![
            It::Usage("tokens", 5),
            It::Respond(200),
            It::Body(b"x"),
            It::End,
        ],
        end,
    )
}

/// [`undeclared_session`] with the plane's request answer stated.
fn undeclared_session_of(
    request: Vec<It>,
    end: Vec<It>,
) -> (Result<super::Ran, SessionError>, Vec<String>, Vec<String>) {
    let seam = Arc::new(Laned::default());
    let rows = Arc::new(Rows::default());
    let money = PortMoney::new(
        Arc::clone(&seam) as Arc<dyn MoneySeam>,
        Arc::from(vec!["tokens".to_string()]),
        Arc::clone(&rows) as Arc<dyn AuditSink>,
    );
    let ctx = UnitCtx {
        call: busbar_contract::caps::CallId::UNBOUND,
        key: UnitKey::new(9),
        origin: OriginKind::Client,
        session: None,
        generation: Generation::FIRST,
        admin_listener: false,
        kernel_verb_only: false,
    };
    let books = UnitBooks::new(&money, &ctx, Some("alice"));
    let plane = Plane {
        request,
        end,
        classes: &["tokens"],
        ..Plane::default()
    };
    let store = Store;
    let resolver = Resolver::new(&store, Some([1; 32]));
    let refusals = CoreRefusals::new();
    let ran = run_session(
        &plane,
        &req(),
        b"{}",
        Drive {
            resolver: &resolver,
            members: None,
            send: None,
            protocol: "openai",
            refusals: &refusals,
            effects: &Quiet,
            books: &books,
            carrier: None,
        },
    );
    let taken = seam.0.lock().unwrap().clone();
    let audited = rows.0.lock().unwrap().clone();
    (ran, taken, audited)
}

/// NEEDS 142 (USAGE-BOUND): a report naming a class the plane did not declare is refused (the unit
/// ends refused, nothing of that report is priced), audited once as `usage_class_undeclared` with the
/// plane and the class, and the usage accepted before bills exactly once (P087B).
#[test]
fn usage_class_undeclared_is_refused_and_audited_once_with_the_plane_and_class() {
    let (ran, taken, audited) =
        undeclared_session(vec![It::Usage("tokens", 7), It::Usage("images", 2)]);
    assert!(
        matches!(
            ran,
            Err(SessionError::Violation(
                crate::plane_driver::port_session::Violation::Usage(
                    crate::plane_driver::usage::UsageInvalid::Class
                )
            ))
        ),
        "the undeclared class refused the session: {ran:?}"
    );
    assert_eq!(
        taken,
        [
            "checkpoint [(0, 5)]",
            "unread Unpriced",
            "checkpoint [(0, 5)]",
            "finished"
        ],
        "the accepted 5 bills once; nothing of the refused report (tokens 7, images 2) is taken"
    );
    let sep = crate::governance::PLANE_LANE_SEP;
    assert_eq!(
        audited,
        [
            "usage_class_undeclared unit:9 plane:plane-a class:images rejected".to_string(),
            format!("plane-usage-unread unit:9 lane:plane-a{sep}b reason:unpriced refused:class degraded"),
        ],
        "one undeclared row naming the plane and the class, then the unread row"
    );
}

/// NEEDS 142 (USAGE-AUDIT-GAPS): the plane's FIRST answer (`request`, before any session exists) names a
/// class it did not declare: the same one `usage_class_undeclared` row, naming the plane and the class,
/// then the unread row; nothing of the refused report is priced.
#[test]
fn usage_class_undeclared_in_the_first_answer_is_audited_once() {
    let (ran, taken, audited) = undeclared_session_of(
        vec![
            It::Usage("tokens", 5),
            It::Usage("images", 2),
            It::Respond(200),
            It::Body(b"x"),
            It::End,
        ],
        vec![],
    );
    assert!(
        matches!(
            ran,
            Err(SessionError::Violation(
                crate::plane_driver::port_session::Violation::Usage(
                    crate::plane_driver::usage::UsageInvalid::Class
                )
            ))
        ),
        "the undeclared class refused the first answer: {ran:?}"
    );
    assert_eq!(
        taken,
        ["unread Unpriced"],
        "nothing of the first answer is priced"
    );
    let sep = crate::governance::PLANE_LANE_SEP;
    assert_eq!(
        audited,
        [
            "usage_class_undeclared unit:9 plane:plane-a class:images rejected".to_string(),
            format!("plane-usage-unread unit:9 lane:plane-a{sep}b reason:unpriced refused:class degraded"),
        ],
        "one undeclared row naming the plane and the class, then the unread row"
    );
}

/// A flood of distinct undeclared classes is refused at the first: one row, for that class only,
/// and a class past the describe's name limit is cut to it (64 bytes).
#[test]
fn usage_class_undeclared_flood_is_audited_once_and_the_class_is_cut_to_the_name_limit() {
    let long: &'static str = Box::leak("x".repeat(100).into_boxed_str());
    let mut end = vec![It::Usage(long, 1)];
    for at in 0..100 {
        end.push(It::Usage(
            Box::leak(format!("flood_{at}").into_boxed_str()),
            1,
        ));
    }
    let (ran, _, audited) = undeclared_session(end);
    assert!(ran.is_err(), "the undeclared class refused the session");
    let undeclared: Vec<_> = audited
        .iter()
        .filter(|row| row.starts_with("usage_class_undeclared "))
        .collect();
    assert_eq!(
        undeclared,
        [&format!(
            "usage_class_undeclared unit:9 plane:plane-a class:{} rejected",
            "x".repeat(64)
        )],
        "audited once, the class cut to 64 bytes, no later class named"
    );
}

#[tokio::test]
async fn a_ticket_gate_asks_the_ticket_store_as_its_instance() {
    let press = Arc::new(Press::default());
    let gate = TicketGate::new(
        Arc::clone(&press) as Arc<dyn Tickets>,
        Namespace {
            plugin: "plane-a".into(),
            name: "front".into(),
            instance: 3,
            slot: 0,
        },
    );
    let door: &dyn TicketDoor = &gate;
    assert!(door.is_ticket("bbt1.abc"));
    assert!(matches!(
        door.admit("aud", "bbt1.abc", 100).await,
        Err(TicketDenied::Expired)
    ));
}

/// The `retry-after` value of the first head in `client`, if it states one.
fn retry_after_of(client: &[ToClient]) -> Option<String> {
    client.iter().find_map(|item| match item {
        ToClient::Head { fields, .. } => fields
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case(b"retry-after"))
            .map(|(_, value)| String::from_utf8_lossy(value).into_owned()),
        _ => None,
    })
}

#[test]
fn an_exhausted_walk_s_wait_rides_on_the_refusal_the_client_gets() {
    let rendered = Plane {
        request: vec![It::Forward],
        pieces: Mutex::new(VecDeque::from([vec![
            It::Respond(503),
            It::Body(b"busy"),
            It::End,
        ]])),
        ..Plane::default()
    };
    let mut walk = Walk {
        wait: Some(30),
        ..Walk::default()
    };
    let ran = run(&rendered, Some(&mut walk), &Log::default()).unwrap();
    assert!(ran.exhausted);
    assert_eq!(retry_after_of(&ran.client).as_deref(), Some("30"));

    let silent = Plane {
        request: vec![It::Forward],
        ..Plane::default()
    };
    let mut walk = Walk {
        wait: Some(7),
        ..Walk::default()
    };
    let ran = run(&silent, Some(&mut walk), &Log::default()).unwrap();
    assert_eq!(
        retry_after_of(&ran.client).as_deref(),
        Some("7"),
        "core's own refusal carries it too"
    );

    let unstated = Plane {
        request: vec![It::Forward],
        ..Plane::default()
    };
    let ran = run(&unstated, Some(&mut Walk::default()), &Log::default()).unwrap();
    assert_eq!(retry_after_of(&ran.client), None, "no wait, no field");
}

/// BYOK-MODEL rule 7 (designer 2A-sec T7, P2): a walk whose last member, a Caller source, found no key on its
/// carrier ends the unit R_AUTH_REQUIRED; the answer the client gets is a 401 whose BODY names the carrier and
/// holds no key, and it carries NO Retry-After, read from the answer itself, even when the walk states a wait.
/// Red until byok-request's P2 fix (port_serve stamps the wait whatever the code). The walk is this file's STUB
/// `Walk` (designer 2A-sec-B TC6): it states the end a Caller walk reaches (the refusal, the carrier, a wait); the
/// real walk reaching that end is driven in `byok_far_end_tests` (rule 7, the 401/403 path).
#[test]
fn a_stub_walk_ending_on_no_caller_key_answers_401_naming_the_carrier_with_no_retry_after() {
    const KEY: &str = "sk-provider-own-key";
    let silent = Plane {
        request: vec![It::Forward],
        ..Plane::default()
    };
    let mut walk = Walk {
        wait: Some(30),
        refusal: Some(busbar_plugin_sdk::fail::refused::R_AUTH_REQUIRED),
        carrier: Some("x-api-key".into()),
        ..Walk::default()
    };
    let ran = run(&silent, Some(&mut walk), &Log::default()).unwrap();
    assert!(ran.exhausted);
    let status = ran.client.iter().find_map(|item| match item {
        ToClient::Head { status, .. } => Some(*status),
        _ => None,
    });
    assert_eq!(status, Some(401), "{:?}", ran.client);
    let body: Vec<u8> = ran
        .client
        .iter()
        .filter_map(|item| match item {
            ToClient::Body(bytes) => Some(bytes.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    let body = String::from_utf8_lossy(&body);
    assert!(
        body.contains("`x-api-key`") && body.contains("BUSBAR-4074"),
        "the 401's one sentence names the carrier: {body}"
    );
    assert!(!body.contains(KEY), "never a key: {body}");
    assert_eq!(
        retry_after_of(&ran.client),
        None,
        "no Retry-After on a missing caller key"
    );
}

/// BYOK-MODEL rule 7 (designer 2A-sec P2): a walk that ends 401 for the caller's own upstream key never carries a
/// Retry-After, whatever wait the walk states (a retry meets the same refusal), and each cause has its own
/// published code and one sentence naming the carrier: no key on it (BUSBAR-4074), or the key on it refused
/// (BUSBAR-4073). Read from the answer the client gets, over this file's STUB `Walk` (TC6).
#[test]
fn a_stub_walks_401_for_the_callers_own_key_names_its_cause_and_carrier_and_carries_no_retry_after()
{
    let body_of = |client: &[ToClient]| {
        client
            .iter()
            .filter_map(|item| match item {
                ToClient::Body(bytes) => Some(String::from_utf8_lossy(bytes).into_owned()),
                _ => None,
            })
            .collect::<String>()
    };
    for (code, published) in [
        (
            busbar_plugin_sdk::fail::refused::R_AUTH_REQUIRED,
            "BUSBAR-4074",
        ),
        (
            busbar_plugin_sdk::fail::refused::R_BAD_CREDENTIAL,
            "BUSBAR-4073",
        ),
    ] {
        let silent = Plane {
            request: vec![It::Forward],
            ..Plane::default()
        };
        let mut walk = Walk {
            wait: Some(30),
            refusal: Some(code),
            carrier: Some("x-api-key".into()),
            ..Walk::default()
        };
        let ran = run(&silent, Some(&mut walk), &Log::default()).unwrap();
        assert!(ran.exhausted);
        assert_eq!(
            statuses(&ran.client).first().map(String::as_str),
            Some("head 401"),
            "{published}: a 401-class answer"
        );
        assert_eq!(
            retry_after_of(&ran.client),
            None,
            "{published}: a 401 for the caller's key carries no Retry-After"
        );
        let body = body_of(&ran.client);
        assert!(
            body.contains("`x-api-key`") && body.contains(published),
            "{published}: the one sentence names the carrier and the code: {body}"
        );
    }
}

#[test]
fn a_retry_after_the_plane_stated_is_never_overwritten() {
    let mut items = vec![
        ToClient::Head {
            status: 429,
            fields: vec![(b"Retry-After".to_vec(), b"9".to_vec())],
        },
        ToClient::End,
    ];
    super::stamp_retry_after(&mut items, Some(30));
    assert_eq!(retry_after_of(&items).as_deref(), Some("9"));
    let Some(ToClient::Head { fields, .. }) = items.first() else {
        panic!("a head");
    };
    assert_eq!(fields.len(), 1);
}

/// A GovState over the real store, for a seat's bindings, built on its own runtime so a
/// synchronous test can hold one.
fn governance() -> Arc<crate::governance::GovState> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(gov_state())
}

/// [`governance`] inside a test's own runtime.
async fn gov_state() -> Arc<crate::governance::GovState> {
    Arc::new(
        crate::governance::GovState::new_with_core(crate::real_store::core().await, None, None)
            .await
            .unwrap(),
    )
}

/// The seat's actual bindings, active and enforcing on [`req`]'s route and walking `pool`, every
/// caller selecting `chosen`.
fn bindings(
    chosen: &crate::plane_driver::port_hooks::Selected,
    governance: Arc<crate::governance::GovState>,
) -> Arc<crate::plane_driver::native_hook_bindings::Bindings> {
    Arc::new(
        crate::plane_driver::native_hook_bindings::Bindings::selecting(
            vec![req().route],
            "pool",
            chosen,
            governance,
        ),
    )
}

#[test]
fn a_native_hook_cannot_run_without_its_admitted_invocation() {
    use crate::plane_driver::port_hooks::{Invocation, Selected, Taps};
    // Active and enforcing; the invocation carries no admitted context, so selection is never
    // reached.
    let chosen = Selected {
        rewrites: Arc::default(),
        gates: Arc::default(),
        policy: None,
        taps: Taps::default(),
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
    };
    struct Hooked(Invocation);
    impl Effects for Hooked {
        fn hooks(&self) -> Option<&Invocation> {
            Some(&self.0)
        }
        fn emit(&self, _: u64, _: &[u8]) {
            panic!("unadmitted hook effects must never escape")
        }
    }
    let effects = Hooked(Invocation {
        binder: bindings(&chosen, governance()),
        principal: None,
        now_s: 1,
        classes: Arc::default(),
        journal: None,
        unit: UnitKey::new(1),
        records: None,
    });
    let plane = Plane {
        request: vec![It::Respond(200), It::End],
        ..Plane::default()
    };
    let store = Store;
    let resolver = Resolver::new(&store, None);
    let refusals = CoreRefusals::new();
    let books = Log::default();
    let result = run_session(
        &plane,
        &req(),
        b"{}",
        Drive {
            resolver: &resolver,
            members: None,
            send: None,
            protocol: "test",
            refusals: &refusals,
            effects: &effects,
            books: &books,
            carrier: None,
        },
    );
    assert!(
        matches!(result, Err(SessionError::HookPrerequisite)),
        "{result:?}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_native_gate_holds_emits_and_tells_response_taps_why_it_refused() {
    use crate::config::{PromptAccess, UserAccess};
    use crate::plane_driver::port_hooks::tests::{configured, Fixture};
    use crate::plane_driver::port_hooks::Invocation;
    use busbar_plugin_sdk::kinds::hook::hook as abi;
    use busbar_ports::hook::{HookAnswer, HookCall, HookPort, HookView};
    use busbar_ports::CallCx;
    struct Gate(tokio::sync::mpsc::UnboundedSender<Vec<(u32, busbar_ports::FactVal)>>);
    impl HookPort for Gate {
        fn points(&self) -> u32 {
            (1 << abi::POINT_ROUTE) | (1 << abi::POINT_NOTIFY)
        }
        fn facts(&self) -> u64 {
            0
        }
        fn on<'a>(&'a self, _: CallCx, point: u32, view: &'a HookView<'a>) -> HookCall<'a> {
            if point == abi::POINT_NOTIFY {
                self.0
                    .send(
                        view.signals
                            .iter()
                            .map(|(key, value)| {
                                (
                                    *key,
                                    match value {
                                        FactRef::U(value) => busbar_ports::FactVal::U(*value),
                                        FactRef::Text(value) => {
                                            busbar_ports::FactVal::Text((*value).into())
                                        }
                                    },
                                )
                            })
                            .collect(),
                    )
                    .unwrap();
            }
            HookCall::Done(Ok(HookAnswer {
                verb: abi::VERB_REJECT,
                reject_status: Some(409),
                order: Vec::new(),
                restrict: Vec::new(),
                message: Some("operator-only".into()),
                rewrite: None,
            }))
        }
    }
    struct Hooked {
        invocation: Invocation,
        context: crate::host_services::InvocationContext,
    }
    impl Effects for Hooked {
        fn hooks(&self) -> Option<&Invocation> {
            Some(&self.invocation)
        }
        fn invocation(&self) -> Option<&crate::host_services::InvocationContext> {
            Some(&self.context)
        }
        fn emit(&self, _: u64, _: &[u8]) {
            panic!("the rejected session emitted before enforcement")
        }
    }
    let (sent, mut received) = tokio::sync::mpsc::unbounded_channel();
    let fixture = Fixture::new();
    let call = configured(Arc::new(Gate(sent)), PromptAccess::No, UserAccess::No);
    let mut selected = fixture.selected.clone();
    // The fixture selects nothing: this gate and this tap are the only ones.
    selected.gates = Arc::from([call.clone()]);
    selected.taps.response = Arc::from([call]);
    let effects = Hooked {
        invocation: Invocation {
            binder: bindings(&selected, gov_state().await),
            principal: None,
            now_s: 1,
            classes: Arc::default(),
            journal: None,
            unit: UnitKey::new(7),
            records: None,
        },
        context: fixture.context.clone(),
    };
    // The session runs on this test's own task, as a request's session does.
    {
        let plane = Plane {
            request: vec![It::Emit, It::Respond(200), It::End],
            ..Plane::default()
        };
        let store = Store;
        let resolver = Resolver::new(&store, None);
        let refusals = CoreRefusals::new();
        let books = Log::default();
        let drive: Drive<'_> = Drive {
            resolver: &resolver,
            members: None,
            send: None,
            protocol: "test",
            refusals: &refusals,
            effects: &effects,
            books: &books,
            carrier: None,
        };
        let result = Box::pin(super::run_session(&plane, &req(), b"{}", drive)).await;
        match result {
            Err(SessionError::HookRefused(refusal)) => {
                assert_eq!(refusal.status, 409);
                assert_eq!(refusal.text, "the request was refused by policy");
            }
            other => panic!("{other:?}"),
        }
        assert_eq!(
            books.0.lock().unwrap().len(),
            1,
            "the refused unit is booked once"
        );
    }
    let signals = tokio::time::timeout(std::time::Duration::from_secs(1), received.recv())
        .await
        .expect("a gate refusal fires its response tap")
        .unwrap();
    assert!(signals.contains(&(abi::S_STAGE, busbar_ports::FactVal::U(abi::STAGE_RESPONSE))));
    assert!(signals.contains(&(abi::S_STATUS, busbar_ports::FactVal::U(409))));
    assert!(signals.contains(&(
        abi::S_OUTCOME,
        busbar_ports::FactVal::Text("rejected_by_gate".into())
    )));
    assert!(
        received.try_recv().is_err(),
        "the response stage fires once"
    );
}

/// Counts every counter the stage registers, by name and label set.
#[derive(Default)]
struct Counted(Mutex<std::collections::BTreeMap<String, Arc<std::sync::atomic::AtomicU64>>>);

impl Counted {
    fn get(&self, series: &str) -> u64 {
        self.0
            .lock()
            .unwrap()
            .get(series)
            .map_or(0, |n| n.load(std::sync::atomic::Ordering::Relaxed))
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
        let labels = key
            .labels()
            .map(|l| format!("{}={}", l.key(), l.value()))
            .collect::<Vec<_>>()
            .join(",");
        let cell = Arc::clone(
            self.0
                .lock()
                .unwrap()
                .entry(format!("{}{{{labels}}}", key.name()))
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

/// DES-NATIVE-HOOKS-PARITY r3 §C: a pool walk's counters are bound with the walk, and the stage
/// reconcile moves them. `busbar_route_policy_selections_total` counts the deciding name (the
/// strategy word of a bound strategy, else the hook name) when an order is installed;
/// `busbar_route_policy_rejections_total` counts a VERB_REJECT at the client refusal's status.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_policy_selections_and_rejections_counters_move() {
    // The member set label key is the fallback plane's stated word (D_METRIC_LABEL): `pool`.
    crate::test_hooks::bind_metric_words_plane();
    use crate::config::{PromptAccess, UserAccess};
    use crate::plane_driver::hooks::{CandidateFacts, Constraint};
    use crate::plane_driver::port_hooks::tests::{configured, Fixture};
    use crate::plane_driver::port_hooks::{Call, Invocation, RouteCounters};
    use crate::plane_driver::port_upstream::Wants;
    use busbar_contract::kept::Text;
    use busbar_plugin_sdk::kinds::hook::hook as abi;
    use busbar_ports::hook::{HookAnswer, HookCall, HookPort, HookView};
    use busbar_ports::CallCx;

    struct Answers(HookAnswer);
    impl HookPort for Answers {
        fn points(&self) -> u32 {
            1 << abi::POINT_ROUTE
        }
        fn facts(&self) -> u64 {
            0
        }
        fn on<'a>(&'a self, _: CallCx, _: u32, _: &'a HookView<'a>) -> HookCall<'a> {
            HookCall::Done(Ok(self.0.clone()))
        }
    }
    fn answer(verb: u32, order: Vec<u32>, reject_status: Option<u16>) -> HookAnswer {
        HookAnswer {
            verb,
            reject_status,
            order,
            restrict: Vec::new(),
            message: None,
            rewrite: None,
        }
    }
    struct Hooked {
        invocation: Invocation,
        context: crate::host_services::InvocationContext,
    }
    impl Effects for Hooked {
        fn hooks(&self) -> Option<&Invocation> {
            Some(&self.invocation)
        }
        fn invocation(&self) -> Option<&crate::host_services::InvocationContext> {
            Some(&self.context)
        }
        fn emit(&self, _: u64, _: &[u8]) {}
    }
    /// The pool walk the hooks see: two members, and the constraint the reconcile installs.
    #[derive(Default)]
    struct Ranked {
        queue: VecDeque<Candidate>,
        constrained: Option<Constraint>,
    }
    impl Members for Ranked {
        fn hook_scope(&mut self, _: &Wants) -> Option<crate::plane_driver::RoutedScope> {
            Some(crate::plane_driver::RoutedScope {
                member_set: Text::fixed("pool"),
                container: Text::EMPTY,
            })
        }
        fn hook_candidates(
            &mut self,
            _: &Wants,
            _: crate::hooks::RequestedSignals,
            each: &mut dyn FnMut(CandidateFacts, &Text),
        ) -> bool {
            for idx in 0..2 {
                let lane = Text::from(std::sync::Arc::<str>::from(format!("lane-{idx}")));
                each(
                    CandidateFacts {
                        idx,
                        ..CandidateFacts::default()
                    },
                    &lane,
                );
            }
            true
        }
        fn hook_constrain(&mut self, _: &Wants, constraint: Constraint) -> bool {
            self.constrained = Some(constraint);
            true
        }
        async fn next(&mut self, _: &Wants) -> Option<Candidate> {
            self.queue.pop_front()
        }
        fn declined(&mut self, _: &Candidate) {}
        fn failed(&mut self, _: &Candidate, _: &Failure) {}
        fn served(&mut self, _: &Candidate) {}
    }

    let fixture = Fixture::new();
    let gate_name: Arc<str> = Arc::from("configured-name");
    let preferring = configured(
        Arc::new(Answers(answer(abi::VERB_PREFER, vec![1, 0], None))),
        PromptAccess::No,
        UserAccess::No,
    );
    let rejecting = configured(
        Arc::new(Answers(answer(abi::VERB_REJECT, Vec::new(), Some(409)))),
        PromptAccess::No,
        UserAccess::No,
    );
    let strategy = Arc::new(Call {
        name: Arc::from("ranking-instance"),
        port: Arc::new(Answers(answer(abi::VERB_PREFER, vec![0, 1], None))),
        timeout: std::time::Duration::from_secs(1),
        output_window: crate::config::DEFAULT_OUTPUT_WINDOW_BYTES,
        prompt: PromptAccess::No,
        user: UserAccess::No,
        signals: crate::hooks::RequestedSignals::default(),
        on_error: crate::config::PolicyOnError::Weighted,
        on_empty: crate::config::PolicyOnError::Reject,
        fallbacks: Vec::new(),
        strategy: Some(Arc::from("cheapest")),
        child_dispatch: None,
        meter: Default::default(),
    });
    let base = fixture.selected.clone();
    let context = fixture.context.clone();
    let governance = gov_state().await;
    let counted = tokio::task::spawn_blocking(move || {
        let counted = Counted::default();
        metrics::with_local_recorder(&counted, || {
            let counters = Arc::new(RouteCounters::bind(
                "pool",
                [&preferring, &rejecting, &strategy],
            ));
            let session = |gates: Vec<Arc<Call>>, policy: Option<Arc<Call>>| {
                let mut selected = base.clone();
                selected.gates = gates.into();
                selected.policy = policy;
                selected.counters = Some(Arc::clone(&counters));
                let effects = Hooked {
                    invocation: Invocation {
                        binder: bindings(&selected, Arc::clone(&governance)),
                        principal: None,
                        now_s: 1,
                        classes: Arc::default(),
                        journal: None,
                        unit: UnitKey::new(7),
                        records: None,
                    },
                    context: context.clone(),
                };
                let plane = forwarding();
                let store = Store;
                let resolver = Resolver::new(&store, Some([1; 32]));
                let refusals = CoreRefusals::new();
                let books = Log::default();
                let mut walk = Ranked {
                    queue: VecDeque::from([candidate()]),
                    ..Ranked::default()
                };
                let mut far = Far;
                let result = run_walked(
                    &plane,
                    &req(),
                    b"{}",
                    Drive {
                        resolver: &resolver,
                        members: Some(&mut walk),
                        send: Some(&mut far),
                        protocol: "openai",
                        refusals: &refusals,
                        effects: &effects,
                        books: &books,
                        carrier: None,
                    },
                );
                (result.map(|_| ()), walk.constrained)
            };

            let (ran, constrained) = session(vec![preferring.clone()], None);
            ran.expect("a gate's order is served");
            let constrained = constrained.expect("the reconcile installs the gate's order");
            assert_eq!(constrained.order, Some(vec![1, 0]));
            assert_eq!(constrained.policy.as_deref(), Some(&*gate_name));

            let (ran, constrained) = session(Vec::new(), Some(strategy.clone()));
            ran.expect("the strategy's order is served");
            let constrained = constrained.expect("the reconcile installs the strategy's order");
            assert_eq!(constrained.order, Some(vec![0, 1]));
            assert_eq!(
                constrained.policy.as_deref(),
                Some("cheapest"),
                "a bound strategy decides under its word, not its instance name"
            );

            match session(vec![rejecting.clone()], None).0 {
                Err(SessionError::HookRefused(refusal)) => assert_eq!(refusal.status, 409),
                other => panic!("{other:?}"),
            }
        });
        counted
    })
    .await
    .unwrap();

    assert_eq!(
        counted.get("busbar_route_policy_selections_total{policy=configured-name,pool=pool}"),
        1,
        "the gate's installed order is one selection"
    );
    assert_eq!(
        counted.get("busbar_route_policy_selections_total{policy=cheapest,pool=pool}"),
        1,
        "the strategy's installed order is one selection under its word"
    );
    assert_eq!(
        counted.get(
            "busbar_route_policy_rejections_total{policy=configured-name,pool=pool,status=409}"
        ),
        1,
        "the gate's VERB_REJECT is one rejection at its status"
    );
    assert_eq!(
        counted.get("busbar_route_policy_selections_total{policy=ranking-instance,pool=pool}"),
        0,
        "a strategy is never counted under its instance name"
    );
}

/// One routed session over a two-member pool walk (no member carries any tag) whose route has
/// `gates` and the member set routing policy `policy`, driven to its end, with every registered
/// code it logged. The fixture is `route_policy_selections_and_rejections_counters_move`'s.
async fn walked_logging(
    gates: Vec<Arc<crate::plane_driver::port_hooks::Call>>,
    policy: Option<Arc<crate::plane_driver::port_hooks::Call>>,
) -> (
    Result<(), SessionError>,
    crate::plane_driver::port_hooks::tests::Diags,
) {
    use crate::plane_driver::hooks::{CandidateFacts, Constraint};
    use crate::plane_driver::port_hooks::tests::{Diags, Fixture};
    use crate::plane_driver::port_hooks::Invocation;
    use crate::plane_driver::port_upstream::Wants;
    use busbar_contract::kept::Text;

    struct Hooked {
        invocation: Invocation,
        context: crate::host_services::InvocationContext,
    }
    impl Effects for Hooked {
        fn hooks(&self) -> Option<&Invocation> {
            Some(&self.invocation)
        }
        fn invocation(&self) -> Option<&crate::host_services::InvocationContext> {
            Some(&self.context)
        }
        fn emit(&self, _: u64, _: &[u8]) {}
    }
    #[derive(Default)]
    struct Ranked {
        queue: VecDeque<Candidate>,
    }
    impl Members for Ranked {
        fn hook_scope(&mut self, _: &Wants) -> Option<crate::plane_driver::RoutedScope> {
            Some(crate::plane_driver::RoutedScope {
                member_set: Text::fixed("pool"),
                container: Text::EMPTY,
            })
        }
        fn hook_candidates(
            &mut self,
            _: &Wants,
            _: crate::hooks::RequestedSignals,
            each: &mut dyn FnMut(CandidateFacts, &Text),
        ) -> bool {
            for idx in 0..2 {
                let lane = Text::from(std::sync::Arc::<str>::from(format!("lane-{idx}")));
                each(
                    CandidateFacts {
                        idx,
                        ..CandidateFacts::default()
                    },
                    &lane,
                );
            }
            true
        }
        fn hook_constrain(&mut self, _: &Wants, _: Constraint) -> bool {
            true
        }
        async fn next(&mut self, _: &Wants) -> Option<Candidate> {
            self.queue.pop_front()
        }
        fn declined(&mut self, _: &Candidate) {}
        fn failed(&mut self, _: &Candidate, _: &Failure) {}
        fn served(&mut self, _: &Candidate) {}
    }

    let fixture = Fixture::new();
    let mut selected = fixture.selected.clone();
    selected.gates = gates.into();
    selected.policy = policy;
    let context = fixture.context.clone();
    let governance = gov_state().await;
    let diags = Diags::default();
    let logged = diags.clone();
    let result = tokio::task::spawn_blocking(move || {
        tracing::subscriber::with_default(logged.subscriber(), || {
            let effects = Hooked {
                invocation: Invocation {
                    binder: bindings(&selected, governance),
                    principal: None,
                    now_s: 1,
                    classes: Arc::default(),
                    journal: None,
                    unit: UnitKey::new(7),
                    records: None,
                },
                context,
            };
            let plane = forwarding();
            let store = Store;
            let resolver = Resolver::new(&store, Some([1; 32]));
            let refusals = CoreRefusals::new();
            let books = Log::default();
            let mut walk = Ranked {
                queue: VecDeque::from([candidate()]),
            };
            let mut far = Far;
            run_walked(
                &plane,
                &req(),
                b"{}",
                Drive {
                    resolver: &resolver,
                    members: Some(&mut walk),
                    send: Some(&mut far),
                    protocol: "openai",
                    refusals: &refusals,
                    effects: &effects,
                    books: &books,
                    carrier: None,
                },
            )
            .map(|_| ())
        })
    })
    .await
    .unwrap();
    (result, diags)
}

/// A routing hook named `name` that answers `verb` (a REJECT at `reject_status`; a RESTRICT to
/// the tag `absent`, which no member carries), `on_empty` deciding an empty restrict.
fn answering_hook(
    name: &str,
    verb: u32,
    reject_status: Option<u16>,
    on_empty: crate::config::PolicyOnError,
) -> Arc<crate::plane_driver::port_hooks::Call> {
    use busbar_plugin_sdk::kinds::hook::hook as abi;
    use busbar_ports::hook::{HookAnswer, HookCall, HookPort, HookView};
    use busbar_ports::CallCx;
    struct Answers(HookAnswer);
    impl HookPort for Answers {
        fn points(&self) -> u32 {
            1 << abi::POINT_ROUTE
        }
        fn facts(&self) -> u64 {
            0
        }
        fn on<'a>(&'a self, _: CallCx, _: u32, _: &'a HookView<'a>) -> HookCall<'a> {
            HookCall::Done(Ok(self.0.clone()))
        }
    }
    let restrict = if verb == abi::VERB_RESTRICT {
        vec![Box::<str>::from("absent")]
    } else {
        Vec::new()
    };
    let mut call = crate::plane_driver::port_hooks::tests::configured(
        Arc::new(Answers(HookAnswer {
            verb,
            reject_status,
            order: Vec::new(),
            restrict,
            message: None,
            rewrite: None,
        })),
        crate::config::PromptAccess::No,
        crate::config::UserAccess::No,
    );
    let held = Arc::get_mut(&mut call).unwrap();
    held.name = Arc::from(name);
    held.on_empty = on_empty;
    call
}

/// BUSBAR-5022: the member set's routing policy that rejects is logged under its code (not the
/// gate's 5019) and the caller is refused at the policy's own status in core's sanitized words.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn err_busbar_5022_a_rejecting_routing_policy_logs_its_code_and_refuses_at_its_status() {
    use crate::diagnostics::ROUTING_POLICY_REJECTED as CODE;
    use busbar_plugin_sdk::kinds::hook::hook as abi;
    let policy = answering_hook(
        "err5022-policy",
        abi::VERB_REJECT,
        Some(409),
        crate::config::PolicyOnError::Reject,
    );
    let (result, diags) = walked_logging(Vec::new(), Some(policy)).await;
    match result {
        Err(SessionError::HookRefused(refusal)) => {
            assert_eq!(refusal.status, 409, "the policy's own status");
            assert_eq!(refusal.text, "the request was refused by policy");
        }
        other => panic!("a rejecting routing policy is the caller's refusal: {other:?}"),
    }
    assert_eq!(CODE.banner().to_string(), "BUSBAR-5022");
    assert_eq!(
        diags.of(&CODE),
        vec![tracing::Level::DEBUG],
        "{:?}",
        diags.codes()
    );
    assert!(diags
        .of(&crate::diagnostics::DECISION_GATE_REJECTED)
        .is_empty());
}

/// BUSBAR-5020 on the request path: a gate's restrict that leaves no member, `on_empty:
/// weighted`, is passed over (the request is served) and logged under its code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn err_busbar_5020_a_gate_restrict_left_empty_is_served_and_logs_its_code() {
    use crate::diagnostics::DECISION_GATE_RESTRICT_WEIGHTED_ESCAPE as CODE;
    use busbar_plugin_sdk::kinds::hook::hook as abi;
    let gate = answering_hook(
        "err5020-gate",
        abi::VERB_RESTRICT,
        None,
        crate::config::PolicyOnError::Weighted,
    );
    let (result, diags) = walked_logging(vec![gate], None).await;
    assert!(result.is_ok(), "the restrict is passed over: {result:?}");
    // The stage enforces the gates' restricts before and again after the policy, so a passed
    // over gate restrict may be logged at each: every line is the code, at debug.
    let levels = diags.of(&CODE);
    assert!(
        !levels.is_empty() && levels.iter().all(|level| *level == tracing::Level::DEBUG),
        "{:?}",
        diags.codes()
    );
}

/// BUSBAR-5021 on the request path: a gate's restrict that leaves no member, `on_empty: reject`,
/// refuses the request (503, the required-gate refusal) and is logged under its code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn err_busbar_5021_a_gate_restrict_left_empty_refuses_and_logs_its_code() {
    use crate::diagnostics::DECISION_GATE_RESTRICT_REJECT as CODE;
    use busbar_plugin_sdk::kinds::hook::hook as abi;
    let gate = answering_hook(
        "err5021-gate",
        abi::VERB_RESTRICT,
        None,
        crate::config::PolicyOnError::Reject,
    );
    let (result, diags) = walked_logging(vec![gate], None).await;
    match result {
        Err(SessionError::HookRefused(refusal)) => assert_eq!(refusal.status, 503),
        other => panic!("an empty rejecting restrict refuses the request: {other:?}"),
    }
    assert_eq!(
        diags.of(&CODE),
        vec![tracing::Level::DEBUG],
        "{:?}",
        diags.codes()
    );
}

/// BUSBAR-5023 on the request path: the routing policy's restrict that leaves no member,
/// `on_empty: weighted`, is passed over (the request is served) and logged under its code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn err_busbar_5023_a_policy_restrict_left_empty_is_served_and_logs_its_code() {
    use crate::diagnostics::ROUTING_POLICY_RESTRICT_WEIGHTED_ESCAPE as CODE;
    use busbar_plugin_sdk::kinds::hook::hook as abi;
    let policy = answering_hook(
        "err5023-policy",
        abi::VERB_RESTRICT,
        None,
        crate::config::PolicyOnError::Weighted,
    );
    let (result, diags) = walked_logging(Vec::new(), Some(policy)).await;
    assert!(result.is_ok(), "the restrict is passed over: {result:?}");
    assert_eq!(
        diags.of(&CODE),
        vec![tracing::Level::DEBUG],
        "{:?}",
        diags.codes()
    );
}

/// BUSBAR-5024 on the request path: the routing policy's restrict that leaves no member,
/// `on_empty: reject`, refuses the request (503) and is logged under its code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn err_busbar_5024_a_policy_restrict_left_empty_refuses_and_logs_its_code() {
    use crate::diagnostics::ROUTING_POLICY_RESTRICT_REJECT as CODE;
    use busbar_plugin_sdk::kinds::hook::hook as abi;
    let policy = answering_hook(
        "err5024-policy",
        abi::VERB_RESTRICT,
        None,
        crate::config::PolicyOnError::Reject,
    );
    let (result, diags) = walked_logging(Vec::new(), Some(policy)).await;
    match result {
        Err(SessionError::HookRefused(refusal)) => assert_eq!(refusal.status, 503),
        other => panic!("an empty rejecting restrict refuses the request: {other:?}"),
    }
    assert_eq!(
        diags.of(&CODE),
        vec![tracing::Level::DEBUG],
        "{:?}",
        diags.codes()
    );
}

/// Owner decision 18, money on the head of an upgrade: the unit's money is admitted before the walk, as for
/// any forwarded request. A key the money callback refuses is answered as any refused request is: no member
/// is dialled, the caller's side is never read for a message, and no 101 is written. (The setup is
/// `pending_money_refusal_holds_emits_even_without_hooks`'s, with a client side that takes messages and a walk that could dial.)
#[test]
fn an_upgrade_whose_money_is_refused_is_answered_before_any_dial_and_any_101() {
    use crate::host_services::{
        InvocationContext, KernelServices, Nest, NestDone, NestRoute, ServingGeneration,
    };
    use crate::plane_driver::port_admission::Pending;
    use crate::plane_driver::port_duplex::{ClientEvent, ClientMessages};
    use crate::plane_driver::port_session::ClientSink;
    use crate::plane_driver::request_admission::{RequestAllocation, RequestRoutes, RequestWalk};
    use crate::refusal::RefusalMap;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll};
    struct NoChildren;
    impl NestRoute for NoChildren {
        fn nest(&self, _: InvocationContext, _: Nest, _: NestDone) {
            panic!("no child before admission");
        }
    }
    let core = Arc::new(KernelServices::new());
    let caller = busbar_contract::services::Caller::for_test(
        Arc::from("seat"),
        busbar_contract::kinds::codes::KindCode::Plane,
    );
    let _lease = core.admit_native_invocation(&caller).unwrap();
    assert!(core.units().pre_admitted_for(
        41,
        &caller,
        crate::host_units::UnitRecord {
            principal: Some(Arc::new(busbar_contract::records::VirtualKey {
                id: "over-budget".into(),
                enabled: true,
                allowed_scopes: Some(vec![busbar_contract::records::ScopeRef::of(
                    "pool",
                    crate::plane_grants::grant::ALL_ITEMS,
                )]),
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
    // The walk the seat's egress makes for this unit, and a catalog in which the model the plane
    // wants ("m") is a walk the key may take: the walk resolves, so the money is what refuses.
    let request_walk = RequestWalk::new(&context).unwrap();
    let routes = {
        use crate::config::{self, providers};
        use crate::plane_driver::provider_catalog::ProviderPlane;
        let grammar = crate::tests::pools_grammar("seat");
        let definitions = providers::catalog_from_str(
            "provider:\n  protocol: wire\n  base_url: https://upstream.example\n",
            &grammar,
        )
        .unwrap();
        let deployment = config::deploy_from_yaml_str(
            "providers:\n  provider: {api_key: none}\npools:\n  models:\n    m:\n      provider: provider\n      upstream_model: wire-m\n",
            &grammar,
        )
        .unwrap();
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
        RequestRoutes::new(
            "seat",
            Some(Arc::from("pool")),
            Some(Arc::new(resolved.catalogs.remove("seat").unwrap())),
            None,
        )
        .unwrap()
    };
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
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let pending = Pending::new(allocation, Arc::new(routes), None, move |receipt| {
        assert!(
            receipt.walk_key().is_some(),
            "the walk resolved before money"
        );
        count.fetch_add(1, Ordering::SeqCst);
        // The key's budget is spent.
        Err(CoreRefusals::new().for_core(0, busbar_plugin_sdk::fail::refused::R_RATE_LIMITED))
    });
    /// The caller's side of an upgrade: it takes messages, and keeps what it was given.
    struct Side {
        messages: ClientMessages,
        items: Mutex<Vec<ToClient>>,
    }
    impl ClientSink for Side {
        fn poll_items(&self, _: &mut Context<'_>, items: &mut Vec<ToClient>) -> Poll<bool> {
            self.items.lock().unwrap().append(items);
            Poll::Ready(true)
        }
        fn messages(&self) -> Option<&ClientMessages> {
            Some(&self.messages)
        }
    }
    struct Upgrading<'a>(&'a Pending, &'a Side);
    impl Effects for Upgrading<'_> {
        fn admission(&self) -> Option<&Pending> {
            Some(self.0)
        }
        fn invocation(&self) -> Option<&InvocationContext> {
            Some(self.0.context())
        }
        fn emit(&self, _: u64, _: &[u8]) {}
        fn client(&self) -> Option<&dyn ClientSink> {
            Some(self.1)
        }
    }
    /// A carrier that counts its dials.
    struct Dialled(usize);
    impl UpSend for Dialled {
        type Rest<'a> = Whole;

        async fn open<'a>(
            &'a mut self,
            _: &'a Candidate,
            _: crate::plane_driver::port_session::UpExchange,
        ) -> Result<UpOpen<Whole>, SendFailed> {
            self.0 += 1;
            Err(SendFailed)
        }
    }
    let plane = Plane {
        request: vec![It::Forward, It::Want(W_MEMBER, "m")],
        ..Plane::default()
    };
    let store = Store;
    let resolver = Resolver::new(&store, None);
    let refusals = CoreRefusals::new();
    // The caller already said something: a refused unit never reads it.
    let (said, from_caller) = tokio::sync::mpsc::channel(1);
    said.try_send(ClientEvent::Closed).unwrap();
    let side = Side {
        messages: ClientMessages::new(from_caller, None),
        items: Mutex::default(),
    };
    let effects = Upgrading(&pending, &side);
    let mut walk = Walk {
        queue: [candidate()].into(),
        request: Some(request_walk),
        ..Walk::default()
    };
    let mut far = Dialled(0);
    let result = run_walked(
        &plane,
        &req(),
        b"{}",
        Drive {
            resolver: &resolver,
            members: Some(&mut walk),
            send: Some(&mut far),
            protocol: "test",
            refusals: &refusals,
            effects: &effects,
            books: &pending,
            carrier: None,
        },
    );
    assert!(
        matches!(result, Err(SessionError::AdmissionRefused(_))),
        "{result:?}"
    );
    assert_eq!(
        asked.load(Ordering::SeqCst),
        1,
        "money is asked once, on the head"
    );
    assert_eq!(far.0, 0, "no member is dialled for a refused unit");
    assert_eq!(
        said.capacity(),
        0,
        "the caller's side is not read for a message"
    );
    assert!(
        side.items.lock().unwrap().is_empty(),
        "no 101 and nothing else is written by the session: the refusal is the listener's HTTP answer"
    );
    assert_eq!(walk.failed, 0);
    assert!(walk.served.is_empty());
}

#[path = "port_serve_money_hooks.rs"]
mod money_hooks;

#[path = "authenticated_route_tests.rs"]
mod authenticated_route;

#[path = "answer_first_admission_tests.rs"]
mod answer_first_admission;

/// The llm plane's settings schema, as much of it as says which member keys are the plane's own: a
/// model owns `upstream_model` (its far-end name), `default_max_tokens`, `reasoning` and
/// `prompt_caching`; a pool member owns `reasoning`.
const LLM_SETTINGS_SCHEMA: &str = r##"{"$defs":{"set":{"properties":{"members":{"items":{"properties":{"reasoning":{}}}}}}},"properties":{"models":{"additionalProperties":{"properties":{"upstream_model":{"x-busbar-role":"upstream-name"},"default_max_tokens":{},"reasoning":{},"prompt_caching":{}}}},"pools":{"additionalProperties":{"$ref":"#/$defs/set"}}},"additionalProperties":{"$ref":"#/$defs/set"}}"##;

/// RC5 (designer 2A-sec-B 16:32): a walk that ends on a credential refusal carries no Retry-After whoever's
/// credential it was: on an Operator member too (the walk names no caller carrier), an R_AUTH_REQUIRED or
/// R_BAD_CREDENTIAL end is answered 401 with no Retry-After, whatever wait the walk states (a retry meets the same
/// refusal until the credential changes); its text stays core's own, naming no carrier. The control: another end
/// keeps the walk's wait. Over this file's stub `Walk` (TC6).
#[test]
fn rc5_a_credential_refusal_end_on_an_operator_member_carries_no_retry_after() {
    for code in [
        busbar_plugin_sdk::fail::refused::R_AUTH_REQUIRED,
        busbar_plugin_sdk::fail::refused::R_BAD_CREDENTIAL,
    ] {
        let silent = Plane {
            request: vec![It::Forward],
            ..Plane::default()
        };
        let mut walk = Walk {
            wait: Some(30),
            refusal: Some(code),
            carrier: None,
            ..Walk::default()
        };
        let ran = run(&silent, Some(&mut walk), &Log::default()).unwrap();
        assert!(ran.exhausted);
        assert_eq!(
            statuses(&ran.client).first().map(String::as_str),
            Some("head 401"),
            "{code}: a 401"
        );
        assert_eq!(retry_after_of(&ran.client), None, "{code}: no Retry-After");
    }
    let silent = Plane {
        request: vec![It::Forward],
        ..Plane::default()
    };
    let mut walk = Walk {
        wait: Some(30),
        ..Walk::default()
    };
    let ran = run(&silent, Some(&mut walk), &Log::default()).unwrap();
    assert_eq!(
        retry_after_of(&ran.client).as_deref(),
        Some("30"),
        "control: another end keeps the walk's wait"
    );
}

/// The one order of a session's records and its client, as they happen.
#[derive(Default)]
struct Order(Arc<Mutex<Vec<String>>>);

impl Order {
    fn note(&self, what: String) {
        self.0.lock().unwrap().push(what);
    }
}

/// A records host that notes each STORE it applies on the shared order.
struct Noted<'a>(&'a Order);

impl IntentHost for Noted<'_> {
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
        key: &'a [u8],
        _: &'a [u8],
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        self.0
            .note(format!("store {}", String::from_utf8_lossy(key)));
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

/// A streamed client that notes each BODY it takes on the shared order.
struct Streamed<'a>(&'a Order);

impl crate::plane_driver::port_session::ClientSink for Streamed<'_> {
    fn poll_items(
        &self,
        _: &mut std::task::Context<'_>,
        items: &mut Vec<ToClient>,
    ) -> std::task::Poll<bool> {
        for item in items.drain(..) {
            if let ToClient::Body(bytes) = item {
                self.0
                    .note(format!("client body {}", String::from_utf8_lossy(&bytes)));
            }
        }
        std::task::Poll::Ready(true)
    }
}

struct Streaming<'a>(Streamed<'a>);

impl Effects for Streaming<'_> {
    fn emit(&self, _: u64, _: &[u8]) {}
    fn client(&self) -> Option<&dyn crate::plane_driver::port_session::ClientSink> {
        Some(&self.0)
    }
}

/// DESIGN-RULING EMIT-AFTER-WRITES (reviewers 2A-move + 2A-sec, 07:30, c2): no to-client byte of an
/// answer reaches a streamed client before that answer's STORE is applied.
#[test]
fn a_writing_answers_body_reaches_the_client_only_after_its_store_is_applied() {
    let order = Order::default();
    let plane = Plane {
        request: vec![
            It::Store(b"requestState"),
            It::Respond(200),
            It::Body(b"x"),
            It::End,
        ],
        ..Plane::default()
    };
    let host = Noted(&order);
    let resolver = Resolver::new(&host, Some([1; 32]));
    let refusals = CoreRefusals::new();
    let effects = Streaming(Streamed(&order));
    run_session(
        &plane,
        &req(),
        b"{}",
        Drive {
            resolver: &resolver,
            members: None,
            send: None,
            protocol: "test",
            refusals: &refusals,
            effects: &effects,
            books: &Log::default(),
            carrier: None,
        },
    )
    .unwrap();
    assert_eq!(
        *order.0.lock().unwrap(),
        ["store requestState", "client body x"]
    );
}

/// IF §12.12 C3 (docs/plugins.md, C3; PT2B W2B-ADV-REV4C F2): a walk that ends with the caller's challenged
/// re-authorizations at their cap is refused 403 `R_DENIED` with core's fixed text, never a failed request (502
/// F_INTERNAL, which a code with no generic row would become). R_DENIED stays out of the generic rows, so an auth
/// or port refusal stating it is answered exactly as before.
#[test]
fn a_walk_ended_at_the_challenge_cap_is_refused_403_r_denied() {
    use crate::refusal::RefusalMap as _;
    use busbar_plugin_sdk::fail::refused::{R_DENIED, R_NOT_FOUND, R_NO_ROUTE};
    let refusals = crate::refusal::CoreRefusals::new();
    let denied = super::walk_end_refusal(&refusals, 7, R_DENIED);
    assert_eq!((denied.status, denied.code), (403, R_DENIED));
    assert_eq!(&*denied.text, "the request was denied");
    // The other ends are unchanged: a provider no member serves is 404 no_destination; the rest are core's rows.
    assert_eq!(
        super::walk_end_refusal(&refusals, 7, R_NOT_FOUND),
        super::super::port_admission::no_destination_refusal()
    );
    assert_eq!(
        super::walk_end_refusal(&refusals, 7, R_NO_ROUTE),
        refusals.for_core(7, R_NO_ROUTE)
    );
    // R_DENIED is not a generic row: core's own map still answers it as a failed request.
    assert_eq!(refusals.for_core(7, R_DENIED).status, 502);
}
