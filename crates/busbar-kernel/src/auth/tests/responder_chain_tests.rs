// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! A4 design 3 and 6: a data chain's responders (D_RESPONDER images) run apart from its verifiers. They are
//! kept first in configured order, their fields are unioned in chain order into one stamp per request, the
//! first RSP_STATUS ends their walk, they never identify and never reach the verdict cache, and a chain of
//! responders alone admits nobody.

use crate::auth::native_chain::{
    AuthInstance, AuthOwners, NativeChain, NativePreparedAnswer, OpenedAuth,
};
use crate::auth::verdicts::{VerdictPolicy, Verdicts};
use crate::inbound::request_snapshot::{ChargedRequestSnapshot, SnapshotInput};
use crate::issued::IssuedCredentials;
use crate::limits::process_admission::{AdmissionClass, ProcessAdmission};
use crate::plane_driver::port_intents::Namespace;
use crate::plane_grants::{KeyRefresh, ReplayGuard};
use crate::plugin_records::RecordsDenied;
use busbar_contract::route::method_bit;
use busbar_contract::secure::SecureVec;
use busbar_plugin_sdk::auth::{self as abi, tag};
use busbar_plugin_sdk::host_side::caller::{BoxFut, CallStack, Caller, InstanceLimits};
use busbar_plugin_sdk::records::{Records, Reply, U32Rec, Writer};
use busbar_ports::auth::{
    decode_respond_ok, decode_verify_ok, AuthIn, AuthPort, LoginAnswer, LoginIn, OutboundAnswer,
    ServeIn, ServeOut, UpstreamIn, Verify, VerifyAnswer, VerifyOk,
};
use busbar_ports::{CallCx, PortError};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// What a scripted member answers: a responder its fields and status, a verifier the subject it identifies.
enum Says {
    Respond(&'static [(&'static str, &'static [u8])], Option<u32>),
    Identify(&'static str),
    NotMine,
    Refuse,
}

struct Member {
    says: Says,
    calls: AtomicUsize,
}

fn unsupported<'a, T: Send + 'a>() -> BoxFut<'a, Result<T, PortError>> {
    Box::pin(async {
        Err(PortError::Call(
            busbar_plugin_sdk::fail::CallError::NotDeclared,
        ))
    })
}

impl AuthPort for Member {
    fn facts(&self) -> u64 {
        0
    }
    fn cred_headers(&self) -> &[Box<str>] {
        &[]
    }
    fn issued_kind(&self) -> Option<&str> {
        None
    }
    fn responder(&self) -> Option<u32> {
        matches!(self.says, Says::Respond(..)).then(|| method_bit("OPTIONS"))
    }
    fn verify<'a>(&'a self, _: CallCx, req: &AuthIn<'_>, _: Option<&[u8]>) -> Verify<'a> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let mut w = Reply::new();
        Verify::Done(Ok(match self.says {
            Says::Respond(fields, status) => {
                for (name, value) in fields {
                    w.put_pair(tag::RSP_FIELD, name, value).unwrap();
                }
                if let Some(value) = status {
                    w.put_pod(tag::RSP_STATUS, &U32Rec { value, _r: 0 })
                        .unwrap();
                }
                let allowed = method_bit(req.method) & method_bit("OPTIONS") != 0;
                VerifyAnswer::Responded(
                    decode_respond_ok(Records::new(w.as_bytes()), allowed).unwrap(),
                )
            }
            Says::NotMine => VerifyAnswer::NotMine,
            Says::Refuse => VerifyAnswer::Refused {
                code: abi::BAD_CREDENTIAL,
                text: "refused".into(),
            },
            Says::Identify(subject) => {
                w.put_text(busbar_plugin_sdk::records::tag::ID_SUBJECT, subject)
                    .unwrap();
                let VerifyOk::Identity(id) = decode_verify_ok(Records::new(w.as_bytes())).unwrap()
                else {
                    panic!("identity")
                };
                VerifyAnswer::Identity(id)
            }
        }))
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

struct Owners;
impl IssuedCredentials for Owners {
    fn lookup<'a>(&'a self, _: u64, _: &'a str, _: &'a str) -> BoxFut<'a, SecureVec> {
        panic!("a responder or an identity answer performs no issued lookup");
    }
}
impl ReplayGuard for Owners {
    fn claim_until<'a>(
        &'a self,
        _: &'a Caller<'_>,
        _: &'a [u8],
        _: u64,
    ) -> BoxFut<'a, Result<bool, RecordsDenied>> {
        Box::pin(async { Ok(true) })
    }
    fn claim<'a>(
        &'a self,
        _: &'a Caller<'_>,
        _: &'a [u8],
        _: u64,
    ) -> BoxFut<'a, Result<bool, RecordsDenied>> {
        Box::pin(async { Ok(true) })
    }
}

fn owners() -> Arc<AuthOwners> {
    let owners = Arc::new(Owners);
    Arc::new(AuthOwners {
        issued: owners.clone(),
        replay: owners,
        cache: Arc::new(Verdicts::new(VerdictPolicy::DEFAULT)),
    })
}

fn member(id: u64, name: &str, says: Says) -> (Arc<AuthInstance>, Arc<Member>) {
    let port = Arc::new(Member {
        says,
        calls: AtomicUsize::new(0),
    });
    let instance = Arc::new(AuthInstance {
        opened: OpenedAuth {
            who: Namespace {
                plugin: "image".into(),
                name: name.into(),
                instance: id,
                slot: 4,
            },
            port: port.clone(),
            methods: abi::M_VERIFY,
            out_of_process: false,
            limits: InstanceLimits::default(),
        },
        keys: Arc::new(KeyRefresh::new(Duration::from_secs(30))),
        holds: Box::default(),
    });
    (instance, port)
}

fn cx() -> CallCx {
    CallCx {
        deadline: Instant::now() + Duration::from_secs(30),
        request_id: 1,
        stack: CallStack::default(),
        mono_ns: 0,
        ledger: busbar_ports::ledger::LedgerKey::NONE,
    }
}

fn head(budget: &Arc<ProcessAdmission>, method: &str) -> Arc<ChargedRequestSnapshot> {
    let lease = budget.try_enter(AdmissionClass::Data).unwrap();
    let fields = [
        ("origin", b"https://app.example".as_slice()),
        ("access-control-request-method", b"POST".as_slice()),
    ];
    ChargedRequestSnapshot::capture(
        SnapshotInput {
            method,
            path: "/example",
            query: "",
            query_present: false,
            authority: "",
            headers: fields.iter().copied(),
            peer: "",
            tls_peer_cert: &[],
            body: &[],
            now_s: 1,
        },
        &lease,
    )
    .unwrap()
}

const ACAO: (&str, &[u8]) = ("access-control-allow-origin", b"https://app.example");
const VARY: (&str, &[u8]) = ("vary", b"origin");
const AFTER: (&str, &[u8]) = ("x-after", b"1");

#[tokio::test]
async fn responders_run_apart_from_verifiers_and_never_identify_or_reach_the_cache() {
    let budget = ProcessAdmission::new(4);
    let (verifier, verifies) = member(1, "keys-like", Says::Identify("client"));
    let (cors, responds) = member(2, "cors", Says::Respond(&[VARY, ACAO], None));
    // Configured after the verifier, the responder still runs first and apart.
    let chain = Arc::new(NativeChain::data(7, vec![verifier, cors], owners()).unwrap());
    assert!(chain.has_responders());
    assert!(chain.matches_names(&["keys-like".into(), "cors".into()]));
    assert!(!chain.matches_names(&["keys-like".into()]));
    assert!(!chain.matches_names(&["cors".into(), "cors".into(), "keys-like".into()]));

    let request = head(&budget, "POST");
    let stamp = chain.respond(cx(), &request).await;
    assert_eq!(stamp.fields().collect::<Vec<_>>(), [VARY, ACAO]);
    assert_eq!(stamp.status(), None);
    assert_eq!(
        verifies.calls.load(Ordering::SeqCst),
        0,
        "respond asks no verifier"
    );

    for _ in 0..2 {
        let answer = chain
            .prepare_snapshot(cx(), Arc::clone(&request))
            .await
            .unwrap();
        assert!(matches!(answer, NativePreparedAnswer::Identity(_)));
    }
    assert_eq!(
        responds.calls.load(Ordering::SeqCst),
        1,
        "the verifier walk never meets a responder"
    );
    // Asked again, the responder is asked again: nothing of its answer is cached.
    let _ = chain.respond(cx(), &request).await;
    assert_eq!(responds.calls.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn fields_union_in_chain_order_and_the_first_status_ends_the_walk() {
    let budget = ProcessAdmission::new(4);
    let (first, _) = member(1, "first", Says::Respond(&[VARY], None));
    let (second, _) = member(2, "second", Says::Respond(&[ACAO], Some(204)));
    let (third, never) = member(3, "third", Says::Respond(&[AFTER], Some(200)));
    let (verifier, verifies) = member(4, "verifier", Says::Identify("client"));
    let chain = NativeChain::data(7, vec![first, verifier, second, third], owners()).unwrap();
    let stamp = chain.respond(cx(), &head(&budget, "OPTIONS")).await;
    assert_eq!(stamp.status(), Some(204));
    assert_eq!(stamp.fields().collect::<Vec<_>>(), [VARY, ACAO]);
    assert!(!stamp.is_empty());
    assert_eq!(
        never.calls.load(Ordering::SeqCst),
        0,
        "the walk ended at the first status"
    );
    assert_eq!(verifies.calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn a_chain_of_responders_alone_admits_nobody() {
    let budget = ProcessAdmission::new(4);
    let (cors, _) = member(2, "cors", Says::Respond(&[VARY, ACAO], None));
    let chain = Arc::new(NativeChain::data(7, vec![cors], owners()).unwrap());
    assert!(!chain.is_open());
    let request = head(&budget, "POST");
    let answer = chain
        .prepare_snapshot(cx(), Arc::clone(&request))
        .await
        .unwrap();
    assert!(
        matches!(answer, NativePreparedAnswer::NotMine),
        "unverified: the uniform 401"
    );
    // Its stamp is still written on that refusal.
    assert_eq!(chain.respond(cx(), &request).await.fields().count(), 2);
}

#[tokio::test]
async fn a_chain_without_responders_stamps_nothing() {
    let budget = ProcessAdmission::new(4);
    let (verifier, _) = member(1, "verifier", Says::Identify("client"));
    let chain = NativeChain::data(7, vec![verifier], owners()).unwrap();
    assert!(!chain.has_responders());
    assert!(chain
        .respond(cx(), &head(&budget, "OPTIONS"))
        .await
        .is_empty());
}

#[tokio::test]
async fn the_chain_moves_past_not_mine_and_stops_at_a_rejection() {
    let budget = ProcessAdmission::new(4);
    let (first, passes) = member(1, "first", Says::NotMine);
    let (second, refuses) = member(2, "second", Says::Refuse);
    let (third, never) = member(3, "third", Says::Identify("client"));
    let request = head(&budget, "POST");
    let alone = Arc::new(NativeChain::data(7, vec![first.clone()], owners()).unwrap());
    let answer = alone.prepare_snapshot(cx(), request.clone()).await.unwrap();
    assert!(matches!(answer, NativePreparedAnswer::NotMine));
    let chain = Arc::new(NativeChain::data(7, vec![first, second, third], owners()).unwrap());
    let answer = chain.prepare_snapshot(cx(), request).await.unwrap();
    assert!(matches!(answer, NativePreparedAnswer::Rejected));
    let calls = [passes, refuses, never].map(|port| port.calls.load(Ordering::SeqCst));
    assert_eq!(calls, [2, 1, 0]);
}
