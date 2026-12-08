// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF §8.6 upstream exchanges over the plane port: what an `upstream` or `piece` answer asks core to send, which
//! member is tried next, what the far end's reply is fed back as, and the probe. The plane is scripted; the far
//! end and the member walk are fakes.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use busbar_plugin_sdk::plane::{
    ATT_DECLINE, ATT_HARD, ATT_OK, ATT_RETRY, FC_CONTEXT_LENGTH, FC_MEMBER_DOWN, FC_RATE_LIMIT,
    FC_RETRY_ELSEWHERE, FC_SERVER, FROM_CLIENT, FROM_UPSTREAM, F_PROBE_OK, P_BODY, P_END, P_HEAD,
    W_MEMBER, W_NEEDS, W_STICKY, W_STREAM, W_UPSTREAM,
};
use busbar_plugin_sdk::records::{tag as g, Records};
use busbar_ports::plane::{PlaneIn, PlaneOut, TargetIn};
use busbar_ports::{FactRef, FactVal, PortError};

use super::{
    probe_wait, Attempted, Candidate, Failure, Members, Need, Needs, ProbeOutcome, SendFailed,
    UpReply, UpSend, Wants, Whole,
};
use busbar_plugin_sdk::host_side::caller::BoxFut;

use crate::plane_driver::port_intents::{IntentHost, Looked, Resolver};
use crate::plane_driver::port_session::{
    finish, Calls, Effects, Origin, SessionError, Task, ToClient, UpExchange, Violation,
};
use crate::plugin_records::{CommitOp, CommitOutcome, RecordsDenied, Scope};

/// The attempt walk, driven to its end on a test runtime.
fn run_attempts<K: Calls + ?Sized, M: Members, S: UpSend>(
    task: &mut Task<'_, K>,
    wants: &Wants,
    dialect: &str,
    model: &str,
    members: &mut M,
    send: &mut S,
    effects: &dyn Effects,
) -> Result<Attempted, SessionError> {
    finish(super::run_attempts(
        task,
        wants,
        dialect,
        model,
        members,
        send,
        &Resolver::new(&NoIntents, None),
        effects,
        &NoAudits,
    ))
}

/// One probe, driven to its end on a test runtime.
fn probe_member<K: Calls + ?Sized, S: UpSend>(
    calls: &K,
    member: &Candidate,
    dialect: &str,
    model: &str,
    send: &mut S,
    effects: &dyn Effects,
) -> Result<ProbeOutcome, SessionError> {
    finish(super::probe_member(
        calls, member, dialect, model, send, &NoAudits, effects,
    ))
}
use crate::retry::{Retry, RetryPolicy, RetrySite};

/// A records host with nothing behind it: the walk's own resolver where a test's plane states no intent. Shared
/// with the duplex walk's tests.
pub(crate) struct NoIntents;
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

/// The session's books where a test's plane states no AUDIT row: a row booked on them is one no answer stated, so
/// it fails the test. Shared with the duplex and dial walks' tests.
pub(crate) struct NoAudits;
impl crate::plane_driver::port_serve::Books for NoAudits {
    fn ended(
        &self,
        _: crate::plane_driver::usage::Ending,
        _: &crate::plane_driver::usage::SessionUsage,
    ) {
    }
    fn audit(&self, row: &crate::plane_driver::port_money::AuditRow) {
        panic!(
            "an AUDIT row no answer of this test stated: {} {}",
            row.action, row.resource
        );
    }
}

#[derive(Clone)]
enum It {
    Respond(u16),
    Header(&'static str, &'static [u8]),
    Body(&'static [u8]),
    End,
    Forward,
    UpCarrier(u32, u32),
    UpMethod(&'static str),
    UpPath(&'static str),
    UpScope(&'static str),
    UpBody(&'static [u8]),
    UpEnd,
    UpCut,
    UpNew(u32, u32, u32),
    ExMsg(u32, u32, u64, &'static [u8]),
    Fact(u32, u64),
    /// W_NEEDS as the plane states it: FACT_TEXT `<want-key>=<decimal>`.
    Need(&'static str),
    Attempt(u32, u32, u64),
    /// A LEDGER row the far end reported for `class`: its total so far in WHOLE units (played as millionths), kept
    /// only for a declared class.
    Usage(&'static str, u64),
    /// LEDGER_UNREAD with its one LU_* reason byte.
    Unread(u8),
    /// OUTPUT-GATE: the output document (`chat1.out`) stated of the answer's client records.
    Output(&'static [u8]),
}

fn play(items: &[It], sink: &mut dyn FnMut(PlaneOut<'_>)) {
    for it in items {
        sink(match it {
            It::Respond(status) => PlaneOut::Respond { status: *status },
            It::Header(n, v) => PlaneOut::Header(n, v),
            It::Body(b) => PlaneOut::Body(b),
            It::End => PlaneOut::End,
            It::Forward => PlaneOut::Forward { stream: false },
            It::UpCarrier(carrier, outbound) => PlaneOut::UpCarrier {
                carrier: *carrier,
                outbound: *outbound,
            },
            It::UpMethod(m) => PlaneOut::UpMethod(m),
            It::UpPath(p) => PlaneOut::UpPath(p),
            It::UpScope(s) => PlaneOut::UpScope(s),
            It::UpBody(b) => PlaneOut::UpBody(b),
            It::UpEnd => PlaneOut::UpEnd,
            It::UpCut => PlaneOut::UpCut,
            It::UpNew(exchange, carrier, outbound) => PlaneOut::UpNew {
                exchange: *exchange,
                carrier: *carrier,
                outbound: *outbound,
            },
            It::ExMsg(exchange, flags, stream, b) => PlaneOut::ExMsg {
                exchange: *exchange,
                flags: *flags,
                stream: *stream,
                bytes: b,
            },
            It::Fact(k, v) => PlaneOut::Fact(*k, FactRef::U(*v)),
            It::Need(text) => PlaneOut::Want(W_NEEDS, FactRef::Text(text)),
            It::Attempt(verdict, class, retry_after_s) => PlaneOut::Attempt {
                verdict: *verdict,
                class: *class,
                retry_after_s: *retry_after_s,
                reason: "why",
            },
            It::Usage(class, amount) => PlaneOut::Ledger {
                thing: class,
                total_micros: *amount * 1_000_000,
            },
            It::Unread(reason) => PlaneOut::LedgerUnread { reason: *reason },
            It::Output(bytes) => PlaneOut::Output {
                content_type: "chat1.out",
                bytes,
            },
        });
    }
}

struct Live(Arc<AtomicBool>);

impl Drop for Live {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// The pieces the plane was handed, one entry per call.
type PieceLog = Mutex<Vec<(u32, u32, u32, Vec<u8>)>>;

#[derive(Default)]
struct Plane {
    /// The usage classes the plane declared at describe (none unless a test states them).
    classes: &'static [&'static str],
    request: Vec<It>,
    upstream: Mutex<VecDeque<Vec<It>>>,
    pieces: Mutex<VecDeque<Vec<It>>>,
    end: Vec<It>,
    probe: Vec<It>,
    piece_log: PieceLog,
    targets: Mutex<Vec<(u32, String, String)>>,
    dropped: Arc<AtomicBool>,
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

    fn usage_metadata(&self) -> (u64, Arc<[busbar_ports::plane::UsageClass]>) {
        (
            0,
            self.classes
                .iter()
                .map(|class| busbar_ports::plane::UsageClass {
                    class: (*class).into(),
                    expected_units: None,
                })
                .collect(),
        )
    }

    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<Live, PortError> {
        play(&self.request, sink);
        Ok(Live(Arc::clone(&self.dropped)))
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
        let items = self.pieces.lock().unwrap().pop_front().unwrap_or_default();
        play(&items, sink);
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

    fn end(&self, s: Live, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        play(&self.end, sink);
        std::mem::forget(s);
        Ok(())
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
        t: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        self.targets
            .lock()
            .unwrap()
            .push((t.attempt, t.upstream.into(), t.member.into()));
        let items = self
            .upstream
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_default();
        play(&items, sink);
        Ok(())
    }

    fn probe(
        &self,
        t: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<Live, PortError> {
        self.targets
            .lock()
            .unwrap()
            .push((t.attempt, t.upstream.into(), t.member.into()));
        play(&self.probe, sink);
        Ok(Live(Arc::clone(&self.dropped)))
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

fn candidate(name: &str) -> Candidate {
    Candidate {
        member_set: "pool".into(),
        qualified_member: "fixture-member".into(),
        identity: crate::plane_driver::port_upstream::TargetIdentity::Registration,
        resource: None,
        upstream: name.into(),
        provider: "{}".into(),
        base_path: "/v1".into(),
        flags: 0,
        params: vec![("region".into(), "eu".into())],
    }
}

fn queue(plane: &Plane, answers: Vec<Vec<It>>) {
    *plane.upstream.lock().unwrap() = answers.into();
}

fn pieces(plane: &Plane, answers: Vec<Vec<It>>) {
    *plane.pieces.lock().unwrap() = answers.into();
}

fn head(status: &str) -> Vec<It> {
    vec![
        It::UpMethod("POST"),
        It::UpPath(Box::leak(format!("/{status}").into_boxed_str())),
    ]
}

#[derive(Default)]
struct Walk {
    queue: VecDeque<Candidate>,
    declined: Vec<String>,
    failed: Vec<(String, u32, u32, u64)>,
    served: Vec<String>,
    /// The needs each pick was asked under, in order.
    needed: Vec<Needs>,
}

impl Members for Walk {
    async fn next(&mut self, wants: &Wants) -> Option<Candidate> {
        self.needed.push(wants.needs.clone());
        self.queue.pop_front()
    }

    fn declined(&mut self, c: &Candidate) {
        self.declined.push(c.upstream.to_string());
    }

    fn failed(&mut self, c: &Candidate, f: &Failure) {
        self.failed
            .push((c.upstream.to_string(), f.verdict, f.class, f.retry_after_s));
    }

    fn served(&mut self, c: &Candidate) {
        self.served.push(c.upstream.to_string());
    }
}

fn walk(names: &[&str]) -> Walk {
    Walk {
        queue: names.iter().map(|n| candidate(n)).collect(),
        ..Walk::default()
    }
}

struct Far {
    replies: VecDeque<Result<UpReply, SendFailed>>,
    sent: Vec<(String, String, String, Vec<u8>)>,
}

impl UpSend for Far {
    type Rest<'a> = Whole;

    async fn open<'a>(
        &'a mut self,
        c: &'a Candidate,
        ex: UpExchange,
    ) -> Result<UpOpen<Whole>, SendFailed> {
        self.sent.push((
            c.upstream.to_string(),
            ex.method.as_deref().unwrap_or_default().to_string(),
            ex.path.as_deref().unwrap_or_default().to_string(),
            ex.body.clone(),
        ));
        self.replies
            .pop_front()
            .unwrap_or(Err(SendFailed))
            .map(UpReply::opened)
    }
}

fn far(replies: Vec<Result<UpReply, SendFailed>>) -> Far {
    Far {
        replies: replies.into(),
        sent: Vec::new(),
    }
}

fn reply(status: u16, body: &[u8]) -> Result<UpReply, SendFailed> {
    Ok(UpReply {
        status,
        headers: vec![(b"content-type".to_vec(), b"application/json".to_vec())],
        body: body.to_vec(),
    })
}

fn target() -> TargetIn<'static> {
    TargetIn {
        attempt: 1,
        flags: 0,
        protocol: "chat",
        member: "m",
        base_path: "",
        upstream: "u",
        provider: "{}",
        params: &[],
        admission: &[],
    }
}

// ---- the decoded exchange ------------------------------------------------------------------------------

#[test]
fn an_upstream_answer_is_exchange_zero_with_its_head_fields_and_body() {
    let plane = Plane {
        request: vec![It::Forward],
        ..Plane::default()
    };
    queue(
        &plane,
        vec![vec![
            It::UpCarrier(1, 0),
            It::UpMethod("POST"),
            It::UpPath("/v1/chat"),
            It::UpScope("s"),
            It::Header("x-a", b"b"),
            It::UpBody(b"{}"),
            It::UpEnd,
        ]],
    );
    let (mut task, _) = Task::begin(&plane, &req(), b"", &Quiet).unwrap();
    let answer = task.upstream(&target(), &Quiet).unwrap();
    let ex = &answer.exchanges[0];
    assert_eq!((ex.id, ex.carrier, ex.outbound), (0, 1, 0));
    assert_eq!(ex.method.as_deref(), Some("POST"));
    assert_eq!(ex.path.as_deref(), Some("/v1/chat"));
    assert_eq!(ex.scope.as_deref(), Some("s"));
    assert_eq!(ex.headers, vec![(b"x-a".to_vec(), b"b".to_vec())]);
    assert_eq!(ex.body, b"{}".to_vec());
    assert!(ex.end && !ex.cut);
    assert!(
        answer.client.is_empty(),
        "no header leaks into the client head"
    );
}

#[test]
fn a_new_exchange_and_its_messages_and_a_cut_are_decoded_in_order() {
    // UP_NEW opens an exchange on the current target, which the request's FORWARD set.
    let plane = Plane {
        request: vec![It::Forward],
        ..Plane::default()
    };
    pieces(
        &plane,
        vec![vec![
            It::UpNew(2, 3, 1),
            It::UpMethod("GET"),
            It::UpPath("/alpha"),
            It::ExMsg(2, 1, 7, b"hi"),
            It::UpCut,
        ]],
    );
    let (mut task, _) = Task::begin(&plane, &req(), b"", &Quiet).unwrap();
    let answer = task.piece(FROM_CLIENT, 0, 0, b"", &Quiet).unwrap();
    let ex = &answer.exchanges[0];
    assert_eq!((ex.id, ex.carrier, ex.outbound), (2, 3, 1));
    assert!(ex.cut);
    assert_eq!(answer.ex_msgs.len(), 1);
    assert_eq!(
        (
            answer.ex_msgs[0].exchange,
            answer.ex_msgs[0].stream,
            &answer.ex_msgs[0].bytes[..]
        ),
        (2, 7, &b"hi"[..])
    );
}

#[test]
fn client_head_fields_and_an_exchange_s_fields_do_not_mix() {
    let plane = Plane {
        request: vec![It::Forward],
        ..Plane::default()
    };
    pieces(
        &plane,
        vec![vec![
            It::Respond(200),
            It::Header("x-client", b"1"),
            It::UpNew(1, 0, 0),
            It::UpMethod("GET"),
            It::UpPath("/p"),
            It::Header("x-up", b"2"),
        ]],
    );
    let (mut task, _) = Task::begin(&plane, &req(), b"", &Quiet).unwrap();
    let answer = task.piece(FROM_CLIENT, 0, 0, b"", &Quiet).unwrap();
    assert_eq!(
        answer.client[0],
        ToClient::Head {
            status: 200,
            fields: vec![(b"x-client".to_vec(), b"1".to_vec())]
        }
    );
    assert_eq!(
        answer.exchanges[0].headers,
        vec![(b"x-up".to_vec(), b"2".to_vec())]
    );
}

#[test]
fn a_body_only_piece_answer_belongs_to_the_exchange_the_piece_named() {
    let plane = Plane::default();
    pieces(&plane, vec![vec![It::UpBody(b"more"), It::UpEnd]]);
    let (mut task, _) = Task::begin(&plane, &req(), b"", &Quiet).unwrap();
    let answer = task.piece(FROM_CLIENT, 3, 0, b"", &Quiet).unwrap();
    assert_eq!(answer.exchanges[0].id, 3);
    assert_eq!(answer.exchanges[0].body, b"more".to_vec());
    assert!(answer.exchanges[0].end);
}

#[test]
fn an_exchange_in_a_request_answer_is_out_of_place() {
    let plane = Plane {
        request: vec![It::UpMethod("GET")],
        ..Plane::default()
    };
    assert!(matches!(
        Task::begin(&plane, &req(), b"", &Quiet).err().unwrap(),
        SessionError::Violation(Violation::UpstreamOutOfPlace(Origin::Request))
    ));
    assert!(plane.dropped.load(Ordering::SeqCst));
}

#[test]
fn exchange_zero_cannot_be_started_by_up_new() {
    let plane = Plane::default();
    pieces(&plane, vec![vec![It::UpNew(0, 0, 0)]]);
    let (mut task, _) = Task::begin(&plane, &req(), b"", &Quiet).unwrap();
    assert!(matches!(
        task.piece(FROM_CLIENT, 0, 0, b"", &Quiet).unwrap_err(),
        SessionError::Violation(Violation::BadExchange)
    ));
}

// ---- wants and the target ---------------------------------------------------------------------------

#[test]
fn wants_are_read_as_typed_facts_and_a_wrong_shape_or_an_unknown_key_is_ignored() {
    let wants = Wants::from_facts(&[
        (W_MEMBER, FactVal::Text("gpt".into())),
        (W_STREAM, FactVal::U(1)),
        (W_UPSTREAM, FactVal::Text("pin".into())),
        (W_STICKY, FactVal::Text("k".into())),
        (0x1FF, FactVal::U(5)),
    ]);
    assert_eq!(wants.member.as_deref(), Some("gpt"));
    assert!(wants.stream);
    assert_eq!(wants.upstream.as_deref(), Some("pin"));
    assert_eq!(wants.sticky.as_deref(), Some("k"));
    let wrong = Wants::from_facts(&[
        (W_MEMBER, FactVal::U(1)),
        (W_STREAM, FactVal::Text("yes".into())),
        (W_STICKY, FactVal::Text("a".repeat(257).into())),
    ]);
    assert_eq!(wrong.member, None);
    assert!(!wrong.stream);
    assert_eq!(wrong.sticky, None);
}

/// ONE-PATH Route: the walk's selector and sticky key are the generic W_MEMBER and W_STICKY (the older
/// sticky name is retired: `a_retired_plane_specific_want_reads_as_nothing`).
#[test]
fn the_generic_sticky_want_is_the_one_sticky_key() {
    let wants = Wants::from_facts(&[
        (W_MEMBER, FactVal::Text("group".into())),
        (W_STICKY, FactVal::Text("s".into())),
    ]);
    assert_eq!(wants.member.as_deref(), Some("group"));
    assert_eq!(wants.sticky.as_deref(), Some("s"));
    let too_long = Wants::from_facts(&[
        (W_STICKY, FactVal::Text("s".repeat(257).into())),
        (W_MEMBER, FactVal::U(1)),
    ]);
    assert_eq!(too_long.sticky, None, "an over-long sticky key is ignored");
    assert_eq!(
        too_long.member, None,
        "a member stated as a number is ignored"
    );
}

/// PT2b F12: the plane-specific wants are retired (`RETIRED_VALUES`): the older sticky name W_AFFINITY and the
/// capability word W_CAPABILITY. Core reads the generic form only (W_STICKY, W_NEEDS): a retired want, in any
/// shape, names no sticky key and no member constraint; the walk reads it as nothing.
#[test]
fn a_retired_plane_specific_want_reads_as_nothing() {
    for name in ["W_AFFINITY", "W_CAPABILITY"] {
        let key = busbar_plugin_sdk::plane::RETIRED_VALUES
            .iter()
            .find(|(retired, _)| *retired == name)
            .map(|(_, number)| *number)
            .unwrap_or_else(|| panic!("{name} is on the plane retired list"));
        for value in [FactVal::Text("k".into()), FactVal::U(1)] {
            assert_eq!(
                Wants::from_facts(&[(key, value)]),
                Wants::default(),
                "{name}"
            );
        }
        let beside = Wants::from_facts(&[
            (key, FactVal::Text("a".into())),
            (W_STICKY, FactVal::Text("s".into())),
        ]);
        assert_eq!(beside.sticky.as_deref(), Some("s"), "{name}");
    }
}

fn need(name: &str, at_least: u64) -> Need {
    Need {
        name: name.into(),
        at_least,
    }
}

/// 1.6 growth (plane.rs W_NEEDS): each need names a capacity and the least the member must carry of it.
/// Core reads the name as opaque text; one name stated twice holds the stricter need. A need of the wrong
/// shape is ignored (the adapter refuses it before it gets here), and a retired want key (`RETIRED_VALUES`) reads as nothing.
#[test]
fn needs_are_read_as_a_name_and_a_least_and_one_name_holds_its_stricter_need() {
    let wants = Wants::from_facts(&[
        (W_NEEDS, FactVal::Text("window=900".into())),
        (W_NEEDS, FactVal::Text("depth.max=3".into())),
        (W_NEEDS, FactVal::Text("window=4000".into())),
        (W_NEEDS, FactVal::Text("window=10".into())),
        (W_NEEDS, FactVal::U(5)),
        (W_NEEDS, FactVal::Text("broken".into())),
        (retired_want(), FactVal::U(900)),
    ]);
    assert_eq!(
        wants.needs,
        vec![need("window", 4000), need("depth.max", 3)]
    );
    assert_eq!(
        wants,
        Wants::from_facts(&[
            (W_NEEDS, FactVal::Text("window=4000".into())),
            (W_NEEDS, FactVal::Text("depth.max=3".into())),
        ]),
        "a retired want key changes nothing"
    );
}

/// 1.6 growth (plane.rs FC_RETRY_ELSEWHERE): a member that cannot serve this request fails over, and a need
/// the same answer states raises the one the later members are walked under; a later failure that states no
/// need raises nothing further.
#[test]
fn a_retry_elsewhere_raises_the_need_the_later_members_are_walked_under() {
    let plane = Plane {
        request: vec![It::Forward],
        ..Plane::default()
    };
    queue(&plane, vec![head("one"), head("two"), head("three")]);
    pieces(
        &plane,
        vec![
            vec![
                It::Attempt(ATT_RETRY, FC_RETRY_ELSEWHERE, 0),
                It::Need("window=4000"),
            ],
            vec![It::Attempt(ATT_RETRY, FC_SERVER, 0)],
            vec![],
            vec![],
            vec![It::Respond(200), It::End],
        ],
    );
    let mut members = walk(&["a", "b", "c"]);
    let mut far = far(vec![reply(400, b"x"), reply(500, b"y"), reply(200, b"z")]);
    let mut task = begin(&plane);
    let wants = Wants {
        needs: [need("window", 900), need("depth", 2)].into(),
        ..Wants::default()
    };
    let out = run_attempts(
        &mut task,
        &wants,
        "chat",
        "m",
        &mut members,
        &mut far,
        &Quiet,
    )
    .unwrap();
    assert_eq!(
        members.failed,
        vec![
            ("a".to_string(), ATT_RETRY, FC_RETRY_ELSEWHERE, 0),
            ("b".to_string(), ATT_RETRY, FC_SERVER, 0)
        ]
    );
    assert_eq!(members.served, vec!["c"]);
    assert!(matches!(out, Attempted::Served { attempts: 3, .. }));
    let raised = Needs::from([need("window", 4000), need("depth", 2)]);
    assert_eq!(
        members.needed,
        vec![wants.needs.clone(), raised.clone(), raised]
    );
}

/// An attempt answer that continues the walk may raise needs: whatever the failure's class or verdict, the
/// need the failing answer states is the one the later members are walked under. Core reads no class for it.
#[test]
fn any_walk_continuing_failure_raises_the_need_its_answer_states() {
    for (verdict, class) in [
        (ATT_RETRY, FC_CONTEXT_LENGTH),
        (ATT_RETRY, FC_SERVER),
        (ATT_HARD, FC_SERVER),
        (ATT_HARD, FC_MEMBER_DOWN),
    ] {
        let plane = Plane {
            request: vec![It::Forward],
            ..Plane::default()
        };
        queue(&plane, vec![head("one"), head("two")]);
        pieces(
            &plane,
            vec![
                vec![It::Attempt(verdict, class, 0), It::Need("axles=6")],
                vec![],
                vec![],
                vec![It::Respond(200), It::End],
            ],
        );
        let mut members = walk(&["a", "b"]);
        let mut far = far(vec![reply(400, b"x"), reply(200, b"z")]);
        let mut task = begin(&plane);
        let wants = Wants {
            needs: [need("axles", 4), need("depth", 2)].into(),
            ..Wants::default()
        };
        let out = run_attempts(
            &mut task,
            &wants,
            "chat",
            "m",
            &mut members,
            &mut far,
            &Quiet,
        )
        .unwrap();
        let case = format!("verdict {verdict} class {class}");
        assert_eq!(
            members.failed,
            vec![("a".to_string(), verdict, class, 0)],
            "{case}"
        );
        assert_eq!(members.served, vec!["b"], "{case}");
        assert!(
            matches!(out, Attempted::Served { attempts: 2, .. }),
            "{case}"
        );
        assert_eq!(
            members.needed,
            vec![
                wants.needs.clone(),
                Needs::from([need("axles", 6), need("depth", 2)])
            ],
            "{case}"
        );
    }
}

#[test]
fn a_candidate_is_the_plane_s_target_with_its_params() {
    let seen = candidate("openai").with_target(2, "chat", "m", |t| {
        (
            t.attempt,
            t.protocol.to_string(),
            t.member.to_string(),
            t.base_path.to_string(),
            t.upstream.to_string(),
            t.provider.to_string(),
            t.params.len(),
            t.params[0].name.get().to_string(),
            t.params[0].value.get().to_vec(),
        )
    });
    assert_eq!(
        seen,
        (
            2,
            "chat".into(),
            "m".into(),
            "/v1".into(),
            "openai".into(),
            "{}".into(),
            1,
            "region".into(),
            b"eu".to_vec()
        )
    );
}

// ---- the attempt walk ---------------------------------------------------------------------------------

fn begin(plane: &Plane) -> Task<'_, Plane> {
    Task::begin(plane, &req(), b"", &Quiet).unwrap().0
}

#[test]
fn a_member_the_plane_declines_is_never_dialled_and_the_next_is_tried() {
    let plane = Plane {
        request: vec![It::Forward],
        ..Plane::default()
    };
    queue(
        &plane,
        vec![vec![It::Attempt(ATT_DECLINE, 0, 0)], head("ok")],
    );
    pieces(
        &plane,
        vec![
            vec![],
            vec![],
            vec![It::Respond(200), It::Body(b"r"), It::End],
        ],
    );
    let mut members = walk(&["a", "b"]);
    let mut far = far(vec![reply(200, b"{}")]);
    let mut task = begin(&plane);
    let out = run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &Quiet,
    )
    .unwrap();
    assert_eq!(members.declined, vec!["a"]);
    assert_eq!(members.served, vec!["b"]);
    assert_eq!(far.sent.len(), 1);
    assert_eq!(far.sent[0].0, "b");
    let Attempted::Served {
        client, attempts, ..
    } = out
    else {
        panic!("served");
    };
    assert_eq!(attempts, 2);
    assert_eq!(client[1], ToClient::Body(bytes::Bytes::from_static(b"r")));
    let numbers: Vec<u32> = plane.targets.lock().unwrap().iter().map(|t| t.0).collect();
    assert_eq!(numbers, vec![1, 2]);
}

#[test]
fn a_retry_verdict_moves_to_the_next_member_and_a_hard_one_names_its_class_and_wait() {
    let plane = Plane {
        request: vec![It::Forward],
        ..Plane::default()
    };
    queue(&plane, vec![head("one"), head("two"), head("three")]);
    pieces(
        &plane,
        vec![
            vec![],
            vec![],
            vec![It::Attempt(ATT_RETRY, FC_SERVER, 0)],
            vec![],
            vec![],
            vec![It::Attempt(ATT_HARD, FC_RATE_LIMIT, 30)],
            vec![],
            vec![],
            vec![It::Respond(200), It::End],
        ],
    );
    let mut members = walk(&["a", "b", "c"]);
    let mut far = far(vec![reply(500, b"x"), reply(429, b"y"), reply(200, b"z")]);
    let mut task = begin(&plane);
    let out = run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &Quiet,
    )
    .unwrap();
    assert_eq!(
        members.failed,
        vec![
            ("a".to_string(), ATT_RETRY, FC_SERVER, 0),
            ("b".to_string(), ATT_HARD, FC_RATE_LIMIT, 30)
        ]
    );
    assert_eq!(members.served, vec!["c"]);
    assert!(matches!(out, Attempted::Served { attempts: 3, .. }));
}

#[test]
fn the_far_end_s_reply_is_fed_back_as_head_then_body_then_end() {
    let plane = Plane {
        request: vec![It::Forward],
        ..Plane::default()
    };
    queue(&plane, vec![head("ok")]);
    pieces(
        &plane,
        vec![vec![], vec![], vec![It::Respond(200), It::End]],
    );
    let mut members = walk(&["a"]);
    let mut far = far(vec![reply(201, b"body")]);
    let mut task = begin(&plane);
    run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &Quiet,
    )
    .unwrap();
    let log = plane.piece_log.lock().unwrap();
    let shape: Vec<(u32, u32, u32)> = log.iter().map(|p| (p.0, p.1, p.2)).collect();
    assert_eq!(
        shape,
        vec![
            (FROM_UPSTREAM, 0, P_HEAD),
            (FROM_UPSTREAM, 0, P_BODY),
            (FROM_UPSTREAM, 0, P_END)
        ]
    );
    assert_eq!(log[1].3, b"body".to_vec());
    let mut recs = Records::new(&log[0].3);
    let status = recs.next().unwrap().unwrap();
    assert_eq!(status.tag, g::H_STATUS);
    assert_eq!(recs.next().unwrap().unwrap().tag, g::PAIR);
}

#[test]
fn a_send_that_fails_before_any_reply_fails_over_without_asking_the_plane() {
    let plane = Plane {
        request: vec![It::Forward],
        ..Plane::default()
    };
    queue(&plane, vec![head("one"), head("two")]);
    pieces(
        &plane,
        vec![vec![], vec![], vec![It::Respond(200), It::End]],
    );
    let mut members = walk(&["a", "b"]);
    let mut far = far(vec![Err(SendFailed), reply(200, b"")]);
    let mut task = begin(&plane);
    let out = run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &Quiet,
    )
    .unwrap();
    assert_eq!(members.failed.len(), 1);
    assert_eq!(members.failed[0].0, "a");
    assert_eq!(members.failed[0].1, ATT_RETRY);
    assert_eq!(members.served, vec!["b"]);
    assert!(matches!(out, Attempted::Served { attempts: 2, .. }));
    // Nothing was pushed to the plane for the failed send: the first piece is the second member's head.
    assert_eq!(plane.piece_log.lock().unwrap()[0].2, P_HEAD);
}

#[test]
fn an_empty_walk_is_exhaustion() {
    let plane = Plane {
        request: vec![It::Forward],
        ..Plane::default()
    };
    let mut members = walk(&[]);
    let mut far = far(vec![]);
    let mut task = begin(&plane);
    let out = run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &Quiet,
    )
    .unwrap();
    assert!(matches!(
        out,
        Attempted::Exhausted {
            attempts: 0,
            local_quota: false
        }
    ));
}

#[test]
fn an_ok_verdict_serves_and_the_plane_s_failure_is_the_error() {
    let plane = Plane {
        request: vec![It::Forward],
        ..Plane::default()
    };
    queue(&plane, vec![head("ok")]);
    pieces(
        &plane,
        vec![
            vec![],
            vec![],
            vec![It::Attempt(ATT_OK, 0, 0), It::Respond(200), It::End],
        ],
    );
    let mut members = walk(&["a"]);
    let mut far = far(vec![reply(200, b"x")]);
    let mut task = begin(&plane);
    assert!(matches!(
        run_attempts(
            &mut task,
            &Wants::default(),
            "chat",
            "m",
            &mut members,
            &mut far,
            &Quiet
        )
        .unwrap(),
        Attempted::Served { .. }
    ));
}

// ---- probe -----------------------------------------------------------------------------------------------

#[test]
fn a_probe_sends_the_plane_s_request_and_the_end_answer_says_whether_the_member_is_well() {
    for (ok, want) in [(1, ProbeOutcome::Healthy), (0, ProbeOutcome::Unhealthy)] {
        let plane = Plane {
            probe: head("ping"),
            end: vec![It::Fact(F_PROBE_OK, ok)],
            ..Plane::default()
        };
        pieces(&plane, vec![vec![], vec![], vec![]]);
        let mut far = far(vec![reply(200, b"pong")]);
        let got = probe_member(&plane, &candidate("a"), "chat", "m", &mut far, &Quiet).unwrap();
        assert_eq!(got, want);
        assert_eq!(far.sent[0].2, "/ping");
        assert!(
            !plane.dropped.load(Ordering::SeqCst),
            "ended, not cancelled"
        );
    }
}

#[test]
fn a_probe_the_plane_declines_or_the_far_end_never_answers_is_not_a_verdict() {
    let declining = Plane {
        probe: vec![It::Attempt(ATT_DECLINE, 0, 0)],
        ..Plane::default()
    };
    let mut quiet = far(vec![]);
    assert_eq!(
        probe_member(&declining, &candidate("a"), "chat", "m", &mut quiet, &Quiet).unwrap(),
        ProbeOutcome::Declined
    );
    let silent = Plane {
        probe: head("ping"),
        ..Plane::default()
    };
    let mut none = far(vec![Err(SendFailed)]);
    assert_eq!(
        probe_member(&silent, &candidate("a"), "chat", "m", &mut none, &Quiet).unwrap(),
        ProbeOutcome::Unhealthy
    );
    assert!(
        silent.dropped.load(Ordering::SeqCst),
        "a probe with no reply is cancelled"
    );
}

struct Policy;

impl RetryPolicy for Policy {
    fn next(&self, site: RetrySite, attempt: u32, _: &PortError) -> Retry {
        assert_eq!(site, RetrySite::PlaneProbe);
        if attempt < 3 {
            Retry::After(Duration::from_secs(u64::from(attempt)))
        } else {
            Retry::Stop
        }
    }
}

#[test]
fn a_failed_probe_call_waits_by_the_probe_site_of_the_retry_policy() {
    assert_eq!(
        probe_wait(&Policy, 1, &nope()),
        Some(Duration::from_secs(1))
    );
    assert_eq!(probe_wait(&Policy, 3, &nope()), None);
}

// ---- streamed replies ---------------------------------------------------------------------------------

use super::{Chunk, UpChunks, UpOpen};
use crate::plane_driver::port_session::ClientSink;
use busbar_plugin_sdk::plane::{P_ERROR, P_TRAILERS};

/// A client sink that keeps what it was handed, in order.
#[derive(Default)]
struct Tap {
    got: Mutex<Vec<ToClient>>,
    gone: AtomicBool,
}

impl ClientSink for Tap {
    fn poll_items(
        &self,
        _: &mut std::task::Context<'_>,
        items: &mut Vec<ToClient>,
    ) -> std::task::Poll<bool> {
        self.got.lock().unwrap().append(items);
        std::task::Poll::Ready(!self.gone.load(Ordering::SeqCst))
    }
}

struct Streaming(Arc<Tap>);

impl Effects for Streaming {
    fn emit(&self, _: u64, _: &[u8]) {}

    fn client(&self) -> Option<&dyn ClientSink> {
        Some(&*self.0)
    }
}

/// How many items the sink held each time the far end was asked for its next chunk.
type Seen = Arc<Mutex<Vec<usize>>>;

struct Reader {
    items: VecDeque<Result<Chunk, SendFailed>>,
    tap: Arc<Tap>,
    seen: Seen,
}

impl UpChunks for Reader {
    async fn next(&mut self) -> Result<Option<Chunk>, SendFailed> {
        self.seen
            .lock()
            .unwrap()
            .push(self.tap.got.lock().unwrap().len());
        match self.items.pop_front() {
            None => Ok(None),
            Some(Ok(chunk)) => Ok(Some(chunk)),
            Some(Err(e)) => Err(e),
        }
    }
}

/// A carrier that streams: each reply is a status and the chunks it yields after its head.
struct Streamer {
    replies: VecDeque<(u16, Vec<Result<Chunk, SendFailed>>)>,
    tap: Arc<Tap>,
    seen: Seen,
}

impl UpSend for Streamer {
    type Rest<'a> = Reader;

    async fn open<'a>(
        &'a mut self,
        _: &'a Candidate,
        _: UpExchange,
    ) -> Result<UpOpen<Reader>, SendFailed> {
        let (status, chunks) = self.replies.pop_front().ok_or(SendFailed)?;
        Ok(UpOpen {
            status,
            headers: vec![(b"content-type".to_vec(), b"text/event-stream".to_vec())],
            rest: Reader {
                items: chunks.into(),
                tap: Arc::clone(&self.tap),
                seen: Arc::clone(&self.seen),
            },
        })
    }

    /// A further exchange (UP_NEW) continues on the same member (`UpSend::follow`, the walk's path
    /// since 3357b3d823): its reply is the next one queued, as a fresh open's would be.
    async fn follow<'a>(
        &'a mut self,
        member: &'a Candidate,
        exchange: UpExchange,
    ) -> Result<UpOpen<Reader>, SendFailed> {
        self.open(member, exchange).await
    }
}

fn streamer(replies: Vec<(u16, Vec<Result<Chunk, SendFailed>>)>) -> (Streamer, Arc<Tap>, Seen) {
    let tap = Arc::new(Tap::default());
    let seen = Seen::default();
    (
        Streamer {
            replies: replies.into(),
            tap: Arc::clone(&tap),
            seen: Arc::clone(&seen),
        },
        tap,
        seen,
    )
}

fn forwarding() -> Plane {
    Plane {
        request: vec![It::Forward],
        ..Plane::default()
    }
}

fn flags_fed(plane: &Plane) -> Vec<u32> {
    plane
        .piece_log
        .lock()
        .unwrap()
        .iter()
        .map(|(_, _, flags, _)| *flags)
        .collect()
}

#[test]
fn a_streamed_reply_is_fed_a_chunk_at_a_time_and_reaches_the_client_as_it_is_written() {
    let plane = forwarding();
    queue(&plane, vec![head("ok")]);
    pieces(
        &plane,
        vec![
            vec![
                It::Respond(200),
                It::Header("content-type", b"text/event-stream"),
            ],
            vec![It::Body(b"one")],
            vec![It::Body(b"two")],
            vec![It::End],
        ],
    );
    let mut members = walk(&["a"]);
    let (mut far, tap, seen) = streamer(vec![(
        200,
        vec![
            Ok(Chunk::Body(b"1".to_vec())),
            Ok(Chunk::Body(b"2".to_vec())),
        ],
    )]);
    let effects = Streaming(Arc::clone(&tap));
    let mut task = begin(&plane);
    let out = run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &effects,
    )
    .unwrap();
    assert_eq!(flags_fed(&plane), vec![P_HEAD, P_BODY, P_BODY, P_END]);
    let got = tap.got.lock().unwrap().clone();
    assert!(matches!(got[0], ToClient::Head { status: 200, .. }));
    assert_eq!(
        &got[1..],
        &[
            ToClient::Body(bytes::Bytes::from_static(b"one")),
            ToClient::Body(bytes::Bytes::from_static(b"two")),
            ToClient::End
        ]
    );
    let Attempted::Served { client, .. } = out else {
        panic!("served");
    };
    assert!(client.is_empty(), "the sink took every item");
    // Before the far end was asked for its first chunk the head had been handed out, and before its second, the
    // first body: nothing waited for the reply to end.
    assert_eq!(*seen.lock().unwrap(), vec![1, 2, 3]);
}

#[test]
fn a_failing_verdict_on_the_head_hands_the_client_nothing_and_the_next_member_serves() {
    let plane = forwarding();
    queue(&plane, vec![head("one"), head("two")]);
    pieces(
        &plane,
        vec![
            vec![It::Attempt(ATT_RETRY, FC_SERVER, 0)],
            vec![It::Respond(200), It::Body(b"ok"), It::End],
            vec![],
            vec![],
        ],
    );
    let mut members = walk(&["a", "b"]);
    let (mut far, tap, _) = streamer(vec![
        (500, vec![Ok(Chunk::Body(b"boom".to_vec()))]),
        (200, vec![]),
    ]);
    let effects = Streaming(Arc::clone(&tap));
    let mut task = begin(&plane);
    run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &effects,
    )
    .unwrap();
    assert_eq!(
        members.failed,
        vec![("a".to_string(), ATT_RETRY, FC_SERVER, 0)]
    );
    assert_eq!(members.served, vec!["b"]);
    let got = tap.got.lock().unwrap().clone();
    assert!(
        got.iter()
            .all(|i| !matches!(i, ToClient::Body(b) if &b[..] == b"boom")),
        "the failed member's reply never reached the client: {got:?}"
    );
}

#[test]
fn a_reply_cut_before_the_client_response_began_fails_the_member_over() {
    let plane = forwarding();
    queue(&plane, vec![head("one"), head("two")]);
    pieces(
        &plane,
        vec![vec![], vec![], vec![It::Respond(200), It::End]],
    );
    let mut members = walk(&["a", "b"]);
    let (mut far, tap, _) = streamer(vec![(200, vec![Err(SendFailed)]), (200, vec![])]);
    let effects = Streaming(tap);
    let mut task = begin(&plane);
    let out = run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &effects,
    )
    .unwrap();
    assert_eq!(
        members.failed,
        vec![("a".to_string(), ATT_RETRY, FC_SERVER, 0)]
    );
    assert_eq!(members.served, vec!["b"]);
    assert!(matches!(out, Attempted::Served { attempts: 2, .. }));
}

#[test]
fn a_reply_cut_after_the_client_response_began_is_a_p_error_and_the_member_stays_served() {
    let plane = forwarding();
    queue(&plane, vec![head("one")]);
    pieces(
        &plane,
        vec![vec![It::Respond(200)], vec![It::Body(b"half")], vec![]],
    );
    let mut members = walk(&["a"]);
    let (mut far, tap, _) = streamer(vec![(
        200,
        vec![Ok(Chunk::Body(b"h".to_vec())), Err(SendFailed)],
    )]);
    let effects = Streaming(tap);
    let mut task = begin(&plane);
    run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &effects,
    )
    .unwrap();
    assert_eq!(flags_fed(&plane), vec![P_HEAD, P_BODY, P_ERROR]);
    let refusal = plane.piece_log.lock().unwrap()[2].3.clone();
    assert!(
        !refusal.is_empty(),
        "one REFUSAL record to render in-stream"
    );
    assert_eq!(members.served, vec!["a"]);
    assert!(members.failed.is_empty());
}

/// XD-LLM-R1 (plane ABI, piece flags: a withheld END): the far end fails after the client response began and
/// the plane answers the P_ERROR with its in-stream failure bytes and LEDGER_UNREAD(LU_TRUNCATED), the usage it
/// read before the fault already stated, and no END, so the caller's response is cut. That ending breaks no
/// rule: the walk ends served with no `Violation` (the one thing `port_charge::charge` charges the image for),
/// the member is recorded served and never failed (its breaker is fed no failure), the client is handed no
/// END, the response is not ended, and the usage read before the fault stands as stated.
#[test]
fn a_plane_that_withholds_end_after_the_answer_began_is_no_plugin_fault_and_no_breaker_failure() {
    let plane = Plane {
        classes: &["text_tokens_out"],
        ..forwarding()
    };
    queue(&plane, vec![head("one")]);
    pieces(
        &plane,
        vec![
            vec![It::Respond(200)],
            vec![It::Body(b"half"), It::Usage("text_tokens_out", 7)],
            vec![
                It::Body(b"failed"),
                It::Unread(busbar_plugin_sdk::records::ledger::LU_TRUNCATED),
            ],
        ],
    );
    let mut members = walk(&["a"]);
    let (mut far, tap, _) = streamer(vec![(
        200,
        vec![Ok(Chunk::Body(b"h".to_vec())), Err(SendFailed)],
    )]);
    let effects = Streaming(Arc::clone(&tap));
    let mut task = begin(&plane);
    let out = run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &effects,
    )
    .expect("a withheld END is no violation: nothing charges the plane's image");
    assert!(matches!(out, Attempted::Served { attempts: 1, .. }));
    assert_eq!(flags_fed(&plane), vec![P_HEAD, P_BODY, P_ERROR]);
    assert_eq!(members.served, vec!["a"], "the member stays served");
    assert!(
        members.failed.is_empty(),
        "no failure is fed to the member's breaker: {:?}",
        members.failed
    );
    let got = tap.got.lock().unwrap().clone();
    assert!(
        got.iter()
            .any(|item| matches!(item, ToClient::Body(b) if &b[..] == b"failed")),
        "the in-stream failure reached the client: {got:?}"
    );
    assert!(
        !got.iter().any(|item| matches!(item, ToClient::End)),
        "no END was handed to the client: its response is cut, not ended: {got:?}"
    );
    assert!(!task.response_ended(), "the response was never ended");
    assert_eq!(
        task.usage().last(),
        &[crate::plane_driver::usage::Reported {
            class: "text_tokens_out".into(),
            source: crate::plane_driver::usage::SRC_REPORTED,
            amount: 7_000_000,
            scale: crate::plane_driver::usage::LEDGER_SCALE,
        }][..],
        "the usage read before the fault stands as stated"
    );
}

/// One whole served answer whose last piece states `tail` before its END: the task after the walk.
fn served_with_tail(plane: &Plane, tail: Vec<It>) -> Task<'_, Plane> {
    queue(plane, vec![head("one")]);
    pieces(
        plane,
        vec![vec![It::Respond(200)], vec![It::Body(b"answer")], tail],
    );
    let mut members = walk(&["a"]);
    let (mut far, tap, _) = streamer(vec![(200, vec![Ok(Chunk::Body(b"x".to_vec()))])]);
    let effects = Streaming(tap);
    let mut task = begin(plane);
    let out = run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &effects,
    )
    .expect("a whole answer is served");
    assert!(matches!(out, Attempted::Served { attempts: 1, .. }));
    task
}

/// LEDGER-PLANE-DECIDES (owner 25 Nov 10:37): the plane decides what is ledgered; core never invents
/// a count. A served answer whose plane states no count, only LEDGER_UNREAD, keeps no usage and its end
/// bills none (`Bill::Estimate`, which posts nothing: port_money's end with no usage only finishes):
/// no one-call-one-unit floor stands in, so ledger x rate is 0. A count the plane does state, even a
/// lone 1, is kept exactly as stated and is what the end bills.
#[test]
fn core_ledgers_only_the_counts_a_plane_states_and_never_a_floor_of_its_own() {
    use crate::plane_driver::usage::{bill, Bill, Ending, Reported};

    let silent = Plane {
        classes: &["calls"],
        ..forwarding()
    };
    let task = served_with_tail(
        &silent,
        vec![
            It::Unread(busbar_plugin_sdk::records::ledger::LU_UNREADABLE),
            It::End,
        ],
    );
    assert!(
        task.usage().last().is_empty(),
        "a plane that states no count leaves core no count: {:?}",
        task.usage().last()
    );
    assert_eq!(
        bill(Ending::End, task.usage()),
        Bill::Estimate,
        "an end with no stated count bills nothing: core never substitutes one"
    );

    let stated = Plane {
        classes: &["calls"],
        ..forwarding()
    };
    let task = served_with_tail(&stated, vec![It::Usage("calls", 1), It::End]);
    assert_eq!(
        task.usage().last(),
        &[Reported {
            class: "calls".into(),
            source: crate::plane_driver::usage::SRC_REPORTED,
            amount: 1_000_000,
            scale: crate::plane_driver::usage::LEDGER_SCALE,
        }][..],
        "the plane's own count passes through unchanged"
    );
    assert!(
        matches!(bill(Ending::End, task.usage()), Bill::Usage(_)),
        "the stated count is what the end bills"
    );
}

/// X4U-UNREAD point 2 (reviewer 1 RULING X4 Q-A): row 11's LEDGER_UNREAD reaches the money. The
/// reason a piece answer states is kept on the session's usage (the one set every end hands its
/// books), under core's word, beside the usage read before it, which stands as stated: a mark,
/// never a usage figure.
#[test]
fn a_stated_usage_unread_rides_the_session_usage_its_end_hands_the_money() {
    let plane = Plane {
        classes: &["text_tokens_out"],
        ..forwarding()
    };
    queue(&plane, vec![head("one")]);
    pieces(
        &plane,
        vec![
            vec![It::Respond(200)],
            vec![It::Body(b"half"), It::Usage("text_tokens_out", 7)],
            vec![
                It::Body(b"failed"),
                It::Unread(busbar_plugin_sdk::records::ledger::LU_TRUNCATED),
            ],
        ],
    );
    let mut members = walk(&["a"]);
    let (mut far, tap, _) = streamer(vec![(
        200,
        vec![Ok(Chunk::Body(b"h".to_vec())), Err(SendFailed)],
    )]);
    let effects = Streaming(Arc::clone(&tap));
    let mut task = begin(&plane);
    run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &effects,
    )
    .expect("served");
    assert_eq!(
        task.usage().unread(),
        Some(crate::plane_driver::usage::StatedUnread::Truncated),
        "the plane's LEDGER_UNREAD is the session's, for its end to mark"
    );
    assert_eq!(task.usage().last().len(), 1, "the usage read before stands");
    assert_eq!(task.usage().last()[0].amount, 7_000_000);
}

#[test]
fn the_far_end_s_trailing_fields_are_fed_as_pair_records() {
    let plane = forwarding();
    queue(&plane, vec![head("one")]);
    pieces(&plane, vec![vec![It::Respond(200)], vec![], vec![], vec![]]);
    let mut members = walk(&["a"]);
    let (mut far, tap, _) = streamer(vec![(
        200,
        vec![
            Ok(Chunk::Body(b"b".to_vec())),
            Ok(Chunk::Trailers(b"grpc-status: 0\r\n".to_vec())),
        ],
    )]);
    let effects = Streaming(tap);
    let mut task = begin(&plane);
    run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &effects,
    )
    .unwrap();
    assert_eq!(flags_fed(&plane), vec![P_HEAD, P_BODY, P_TRAILERS, P_END]);
    let trailers = plane.piece_log.lock().unwrap()[2].3.clone();
    let mut found = Vec::new();
    for rec in Records::new(&trailers) {
        let rec = rec.unwrap();
        assert_eq!(rec.tag, g::PAIR);
        found.push(rec);
    }
    assert_eq!(found.len(), 1);
}

#[test]
fn a_client_that_went_away_stops_the_reading() {
    let plane = forwarding();
    queue(&plane, vec![head("one")]);
    pieces(
        &plane,
        vec![vec![It::Respond(200), It::Body(b"x")], vec![It::Body(b"y")]],
    );
    let mut members = walk(&["a"]);
    let (mut far, tap, seen) = streamer(vec![(
        200,
        vec![
            Ok(Chunk::Body(b"1".to_vec())),
            Ok(Chunk::Body(b"2".to_vec())),
        ],
    )]);
    tap.gone.store(true, Ordering::SeqCst);
    let effects = Streaming(Arc::clone(&tap));
    let mut task = begin(&plane);
    run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &effects,
    )
    .unwrap();
    assert_eq!(flags_fed(&plane), vec![P_HEAD]);
    assert!(seen.lock().unwrap().is_empty(), "no chunk was read");
}

/// A client side with a core-decided end ([`ClientSink::cut`]): what it is handed goes to `tap`.
struct CutTap {
    tap: Arc<Tap>,
    cut: tokio_util::sync::CancellationToken,
}

impl ClientSink for CutTap {
    fn poll_items(
        &self,
        cx: &mut std::task::Context<'_>,
        items: &mut Vec<ToClient>,
    ) -> std::task::Poll<bool> {
        self.tap.poll_items(cx, items)
    }

    fn cut(&self) -> Option<tokio_util::sync::CancellationToken> {
        Some(self.cut.clone())
    }
}

struct CutStreaming(CutTap);

impl Effects for CutStreaming {
    fn emit(&self, _: u64, _: &[u8]) {}

    fn client(&self) -> Option<&dyn ClientSink> {
        Some(&self.0)
    }
}

/// A far end whose first reply streams and whose follow exchange's reply is held: the unit's cut
/// fires while the walk waits on it. Were the wait unraced, the reply would come on its next poll.
struct CutOnFollow {
    first: Option<(u16, Vec<Result<Chunk, SendFailed>>)>,
    cut: tokio_util::sync::CancellationToken,
    tap: Arc<Tap>,
    seen: Seen,
    /// The follow exchange was sent (the walk waited on its reply).
    asked: Arc<AtomicBool>,
    /// The follow exchange's reply was handed to the walk (its wait outlived the cut).
    answered: Arc<AtomicBool>,
}

impl CutOnFollow {
    fn reader(&self, chunks: Vec<Result<Chunk, SendFailed>>) -> Reader {
        Reader {
            items: chunks.into(),
            tap: Arc::clone(&self.tap),
            seen: Arc::clone(&self.seen),
        }
    }
}

impl UpSend for CutOnFollow {
    type Rest<'a> = Reader;

    async fn open<'a>(
        &'a mut self,
        _: &'a Candidate,
        _: UpExchange,
    ) -> Result<UpOpen<Reader>, SendFailed> {
        let (status, chunks) = self.first.take().ok_or(SendFailed)?;
        Ok(UpOpen {
            status,
            headers: vec![(b"content-type".to_vec(), b"text/event-stream".to_vec())],
            rest: self.reader(chunks),
        })
    }

    async fn follow<'a>(
        &'a mut self,
        _: &'a Candidate,
        _: UpExchange,
    ) -> Result<UpOpen<Reader>, SendFailed> {
        self.asked.store(true, Ordering::SeqCst);
        // The unit is cut (its client gone, its key revoked, a drain) while its far end holds the reply.
        self.cut.cancel();
        tokio::task::yield_now().await;
        self.answered.store(true, Ordering::SeqCst);
        Ok(UpOpen {
            status: 200,
            headers: vec![(b"content-type".to_vec(), b"text/event-stream".to_vec())],
            rest: self.reader(vec![Ok(Chunk::Body(b"late".to_vec()))]),
        })
    }
}

/// ADMITTED-UNIT c2 (reviewer 1, round-2245): a cut that arrives while the walk waits on a FOLLOW
/// exchange's reply (`UpSend::follow`, an UP_NEW the plane opened) lets that far end go at the cut:
/// its reply is never taken, nothing of it is fed to the plane, the member is not failed and no
/// usage is stated, so the unit's owner closes it once at the cut (the 502 cut, nothing charged,
/// its place released) as for a cut during the first open.
#[test]
fn a_cut_while_the_walk_waits_on_a_follow_exchange_lets_the_far_end_go_at_the_cut() {
    let plane = forwarding();
    queue(&plane, vec![head("one")]);
    pieces(
        &plane,
        vec![
            vec![It::Respond(200)],
            vec![
                It::Body(b"first"),
                It::UpNew(1, 0, 0),
                It::UpMethod("POST"),
                It::UpPath("/more"),
            ],
            // The first reply ends upstream; the follow exchange goes out after it.
            vec![],
            // The follow reply's HEAD and BODY, were they ever fed.
            vec![It::Body(b"late")],
            vec![It::Body(b"late")],
        ],
    );
    let mut members = walk(&["a"]);
    let tap = Arc::new(Tap::default());
    let cut = tokio_util::sync::CancellationToken::new();
    let asked = Arc::new(AtomicBool::new(false));
    let answered = Arc::new(AtomicBool::new(false));
    let mut far = CutOnFollow {
        first: Some((200, vec![Ok(Chunk::Body(b"first".to_vec()))])),
        cut: cut.clone(),
        tap: Arc::clone(&tap),
        seen: Seen::default(),
        asked: Arc::clone(&asked),
        answered: Arc::clone(&answered),
    };
    let effects = CutStreaming(CutTap {
        tap: Arc::clone(&tap),
        cut,
    });
    let mut task = begin(&plane);
    let out = run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &effects,
    );
    assert!(asked.load(Ordering::SeqCst), "the follow exchange was sent");
    assert!(
        !answered.load(Ordering::SeqCst),
        "the far end's follow reply was let go at the cut, never taken"
    );
    let fed: Vec<_> = plane
        .piece_log
        .lock()
        .unwrap()
        .iter()
        .map(|(from, exchange, flags, _)| (*from, *exchange, *flags))
        .collect();
    assert_eq!(
        fed,
        vec![
            (FROM_UPSTREAM, 0, P_HEAD),
            (FROM_UPSTREAM, 0, P_BODY),
            (FROM_UPSTREAM, 0, P_END),
        ],
        "nothing of the follow exchange's reply is fed to the plane after the cut"
    );
    assert!(
        members.failed.is_empty(),
        "a cut is no member failure: {:?}",
        members.failed
    );
    assert!(
        task.usage().last().is_empty(),
        "nothing is stated to charge: {:?}",
        task.usage().last()
    );
    // The follow arm ends as a client gone (`fed.gone`), as the reply loop's cut does (reviewer 1):
    // the walk ends at once and the unit's owner settles it at the cut.
    assert!(matches!(out, Ok(Attempted::Served { .. })), "{out:?}");
}

/// The attempt walk's DATA guard is exactly as narrow as it must be: a session with no native DATA
/// unit runs the walk; a DATA unit with a resource selection is not walked (the borrowed sender
/// never runs a selection); a DATA unit with no selection (its route selects nothing) runs it.
/// Ported from `a_data_unit_runs_the_attempt_walk_only_in_the_cohort_its_selection_names` (its
/// selected-cohort half went with the selected-session path, DEL-SELECTED step 2).
#[test]
fn a_data_unit_runs_the_attempt_walk_only_without_a_selection() {
    use super::attempts_driven;
    assert!(attempts_driven(None));
    assert!(
        !attempts_driven(Some(true)),
        "a selection never runs the borrowed sender"
    );
    assert!(attempts_driven(Some(false)));
}

/// W_SIGHT is read as the FACT 1 it is stated as; any other shape, or its absence, is no sighting.
#[test]
fn the_sighting_want_is_read_only_as_a_stated_one() {
    use busbar_plugin_sdk::plane::W_SIGHT;
    assert!(Wants::from_facts(&[(W_SIGHT, FactVal::U(1))]).sight);
    assert!(!Wants::from_facts(&[(W_SIGHT, FactVal::U(0))]).sight);
    assert!(!Wants::from_facts(&[(W_SIGHT, FactVal::Text("1".into()))]).sight);
    assert!(!Wants::from_facts(&[(W_UPSTREAM, FactVal::Text("a".into()))]).sight);
}

// ---- a target reached with the caller's own credential (DESIGN-REFINE section 13) ---------------------

mod caller_rig {
    use std::sync::Arc;

    use busbar_contract::caps::{Pass, Route};
    use busbar_kernel_breaker::cfg::BreakerCfg;
    use busbar_kernel_breaker::{BreakerUnit, LaneState};
    use busbar_kernel_egress::ports::{
        Admit, AttemptOutcome, Breaker, Classified, DestinationId, Outcome, Unavailable,
        UpstreamStatus,
    };

    use crate::plane_driver::far_end::tests::ProbeEgress;
    use crate::plane_driver::port_egress::MemberTarget;
    use crate::plane_driver::{fixed_breaker, Egress, UnitRoute};

    /// The production breaker unit on the default ladder (`store::set_breaker_cfg(None)`), bound as the
    /// root binds it: a hard-down parks the member for the sticky cooldown.
    struct Production {
        unit: BreakerUnit,
        cfg: BreakerCfg,
    }

    impl Production {
        fn state(&self, pool: &str, d: DestinationId, now: u64, t: &Pass<Route>) -> LaneState {
            busbar_kernel_breaker::Breaker::state(&self.unit, pool, d, now, t)
        }
    }

    impl Breaker for Production {
        fn observe_attempt(
            &self,
            pool: &str,
            d: DestinationId,
            attempt: AttemptOutcome<'_>,
            now: u64,
            t: &Pass<Route>,
        ) -> bool {
            self.unit
                .observe_attempt(pool, d, attempt, &self.cfg, now, t)
        }

        fn try_admit(&self, pool: &str, d: DestinationId, now: u64) -> Result<Admit, Unavailable> {
            self.unit
                .try_admit(pool, d, now)
                .map_err(|state| match state {
                    LaneState::Suppressed { until } => Unavailable::BreakerOpen { until },
                    LaneState::BudgetExhausted => Unavailable::BudgetExhausted,
                    LaneState::ProbeInFlight | LaneState::Ready => Unavailable::ProbeInFlight,
                })
        }

        fn unavailable(
            &self,
            pool: &str,
            d: DestinationId,
            now: u64,
            t: &Pass<Route>,
        ) -> Option<Unavailable> {
            match self.state(pool, d, now, t) {
                LaneState::Ready => None,
                LaneState::Suppressed { until } => Some(Unavailable::BreakerOpen { until }),
                LaneState::BudgetExhausted => Some(Unavailable::BudgetExhausted),
                LaneState::ProbeInFlight => Some(Unavailable::ProbeInFlight),
            }
        }

        fn ready(&self, pool: &str, d: DestinationId, now: u64, t: &Pass<Route>) -> bool {
            matches!(self.state(pool, d, now, t), LaneState::Ready)
        }

        fn admissible(&self, d: DestinationId) -> bool {
            self.unit.budget_remaining(d) != Some(0)
        }

        fn cooldown_remaining(
            &self,
            pool: &str,
            d: DestinationId,
            now: u64,
            t: &Pass<Route>,
        ) -> u64 {
            match self.state(pool, d, now, t) {
                LaneState::Suppressed { until } => until.saturating_sub(now),
                _ => 0,
            }
        }

        fn classify(&self, _: DestinationId, status: UpstreamStatus) -> Classified {
            use busbar_kernel_breaker::classify::Reading as Answer;
            let reading = if status.class.is_none() && status.fault.is_none() {
                Answer::NoAnswer
            } else {
                Answer::Answered(status.fault)
            };
            busbar_kernel_breaker::port::classify_upstream(
                busbar_kernel_breaker::port::UpstreamStatus {
                    retry_after: status.retry_after,
                    reading,
                },
            )
        }

        fn observe(
            &self,
            pool: &str,
            d: DestinationId,
            outcome: Outcome,
            now: u64,
            t: &Pass<Route>,
        ) -> bool {
            busbar_kernel_breaker::Breaker::observe(&self.unit, pool, d, outcome, &self.cfg, now, t)
        }

        fn suppressed_since(&self, d: DestinationId, now: u64) -> Option<u64> {
            self.unit.suppressed_since(d, now)
        }

        fn probed(&self, d: DestinationId, outcome: Outcome, now: u64, t: &Pass<Route>) {
            self.unit
                .probed(d, outcome, &|_| Some(self.cfg.clone()), now, t);
        }

        fn release_probe(&self, pool: &str, d: DestinationId, epoch: u64, _: u64) {
            self.unit.release_probe(pool, d, epoch);
        }

        fn spend_budget(&self, d: DestinationId) -> bool {
            self.unit.spend_budget(d)
        }

        fn refund_budget(&self, d: DestinationId) {
            self.unit.refund_budget(d);
        }
    }

    pub(super) const POOL: &str = "p";

    /// The far-end rig's walk over pool `p` and its one member `m0` (destination 1), which answers every
    /// request 401, with the production breaker behind it. `caller_owned` binds the member to a Caller source
    /// (`upstream_credentials: passthrough`: the caller's own key on `x-api-key`); otherwise it presents its own
    /// configured credential.
    pub(super) fn egress(rig: &ProbeEgress, caller_owned: bool) -> Egress {
        egress_on(rig, caller_owned, false)
    }

    /// [`egress`], its member's breaker `tripped` long ago: cooled down, so the next pick is its one recovery probe.
    pub(super) fn egress_on(rig: &ProbeEgress, caller_owned: bool, tripped: bool) -> Egress {
        let e = &rig.egress;
        let pools = e.member_sets.clone();
        let mut routes = e.routes.clone();
        if caller_owned {
            rig.secure();
            routes.get_mut(&DestinationId::new(1)).unwrap().auth =
                Some(crate::plane_driver::far_end::tests::byok_far_end_tests::caller_binding(0).0);
        }
        let breaker = Production {
            unit: BreakerUnit::new(),
            cfg: crate::store::set_breaker_cfg(None),
        };
        if tripped {
            let failure = Outcome::Transient { retry_after: None };
            let (member, t) = (DestinationId::new(1), token());
            while !breaker.observe(POOL, member, failure, 1, &t) {}
        }
        Egress {
            caller: e.caller,
            conns: Arc::clone(&e.conns),
            breaker: fixed_breaker(Arc::new(breaker) as Arc<dyn Breaker>),
            capacity: Arc::clone(&e.capacity),
            clock: e.clock.clone(),
            journal: Arc::clone(&e.journal),
            telemetry: Arc::clone(&e.telemetry),
            member_sets: pools,
            routes,
            stream_ceiling_secs: e.stream_ceiling_secs,
            stated_ceiling_secs: e.stated_ceiling_secs,
            error_body_max: e.error_body_max,
            request_body_max: e.request_body_max,
            caller_fields: e.caller_fields.clone(),
            described: Default::default(),
        }
    }

    /// One unit's route over the pool, carrying the admitted head (the caller's own key on `x-api-key`).
    pub(super) fn route() -> UnitRoute {
        crate::plane_driver::far_end::tests::byok_far_end_tests::admitted_route(UnitRoute {
            member_set: POOL.into(),
            ..UnitRoute::default()
        })
    }

    pub(super) fn token() -> Pass<Route> {
        let kernel = crate::teller::Kernel::new();
        Pass::mint(kernel.seal())
    }

    /// The member's target record, stating `flags`.
    pub(super) fn stating(flags: u32) -> MemberTarget {
        MemberTarget {
            flags,
            ..MemberTarget::bare()
        }
    }
}

/// One unit over `egress`: the plane's request walked through the real egress walk and far end.
async fn request_once(
    egress: &crate::plane_driver::Egress,
    plane: &Plane,
) -> Result<Attempted, SessionError> {
    use crate::plane_driver::port_egress::{EgressWalk, MemberTarget};
    use crate::plane_driver::request_admission::RequestMemberSetReceipt;
    let token = caller_rig::token();
    let make = |_: &Wants, _: Option<&RequestMemberSetReceipt>| egress.unit(caller_rig::route());
    let targets = |_: &str, _: &str| -> Option<MemberTarget> { Some(caller_rig::stating(0)) };
    let verify = crate::plane_driver::verify_step::SeatVerify::new(None, caller_rig::POOL);
    let walk = EgressWalk::new(&make, &token, &targets, &verify);
    let mut task = begin(plane);
    Box::pin(super::run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut walk.members(),
        &mut walk.sender(),
        &Resolver::new(&NoIntents, None),
        &Quiet,
        &NoAudits,
    ))
    .await
}

/// DESIGN-REFINE section 13 (NEEDS 354): core tells the plane, on the member's `Target`, that this attempt
/// presents the caller's own credential (`TGT_CALLER_OWNED`): a passthrough member is flagged, a member
/// presenting its own configured credential is not, and a target record cannot state the flag itself.
#[tokio::test]
async fn caller_owned_target_is_flagged() {
    use crate::plane_driver::far_end::tests::ProbeEgress;
    use crate::plane_driver::port_egress::{EgressWalk, MemberTarget};
    use crate::plane_driver::request_admission::RequestMemberSetReceipt;
    use busbar_plugin_sdk::plane::TGT_CALLER_OWNED;
    for (case, caller_owned, stated, expected) in [
        ("a passthrough member", true, 0, TGT_CALLER_OWNED),
        ("an own-credential member", false, 0, 0),
        (
            "an own-credential member whose record states the flag",
            false,
            TGT_CALLER_OWNED,
            0,
        ),
    ] {
        let rig = ProbeEgress::answering(401);
        let egress = caller_rig::egress(&rig, caller_owned);
        let token = caller_rig::token();
        let make =
            |_: &Wants, _: Option<&RequestMemberSetReceipt>| egress.unit(caller_rig::route());
        let targets =
            move |_: &str, _: &str| -> Option<MemberTarget> { Some(caller_rig::stating(stated)) };
        let verify = crate::plane_driver::verify_step::SeatVerify::new(None, caller_rig::POOL);
        let walk = EgressWalk::new(&make, &token, &targets, &verify);
        let mut members = walk.members();
        let picked = members
            .next(&Wants::default())
            .await
            .unwrap_or_else(|| panic!("{case}: m0 is picked"));
        assert_eq!(
            picked.with_target(1, "chat", "m", |t| t.flags),
            expected,
            "{case}: the Target's flags"
        );
    }
}

/// DESIGN-REFINE section 13 guard: a plane that answers a caller-owned attempt ATT_HARD with FC_AUTH (the
/// caller's own key refused) records nothing on the breaker (ATT_RELAY for it), so one caller's bad key
/// never benches a member every tenant shares: the next request still reaches it. The control: the same
/// verdict on a member presenting its own credential benches it, and the next request never reaches it.
#[tokio::test]
async fn a_caller_owned_auth_hard_never_benches_the_member() {
    use crate::plane_driver::far_end::tests::ProbeEgress;
    use busbar_plugin_sdk::plane::FC_AUTH;
    let refusing = || {
        let plane = Plane {
            request: vec![It::Forward],
            ..Plane::default()
        };
        queue(&plane, vec![head("chat")]);
        pieces(&plane, vec![vec![It::Attempt(ATT_HARD, FC_AUTH, 0)]]);
        plane
    };
    for caller_owned in [true, false] {
        let rig = ProbeEgress::answering(401);
        let egress = caller_rig::egress(&rig, caller_owned);
        let first = refusing();
        let _ = Box::pin(request_once(&egress, &first)).await;
        assert_eq!(
            first
                .targets
                .lock()
                .unwrap()
                .first()
                .map(|(_, u, _)| u.clone()),
            Some("m0".to_string()),
            "caller_owned={caller_owned}: the first request reached m0"
        );
        let next = refusing();
        let _ = Box::pin(request_once(&egress, &next)).await;
        let reached: Vec<String> = next
            .targets
            .lock()
            .unwrap()
            .iter()
            .map(|(_, u, _)| u.clone())
            .collect();
        if caller_owned {
            assert_eq!(
                reached.first().map(String::as_str),
                Some("m0"),
                "the caller's own refused key benched nothing: the next request reaches m0"
            );
        } else {
            assert!(
                reached.is_empty(),
                "control: the member's own refused credential benches it: {reached:?}"
            );
        }
    }
}

/// Designer 2A-sec T7 (P3): a caller's own key the upstream answers rate-limited (FC_RATE_LIMIT, a 429) is that
/// caller's limit, never the shared member's: after one caller's limited requests a second caller is still
/// served by the member. The control: the same answers on the member's own configured credential bench it.
/// Red until byok-request's P3 fix (the breaker table reads only a hard fault on a caller's key as the caller's).
#[tokio::test]
async fn a_second_caller_is_still_served_after_another_callers_key_is_rate_limited() {
    use crate::plane_driver::far_end::tests::ProbeEgress;
    const LIMITED: usize = 10;
    let limited = || {
        let plane = Plane {
            request: vec![It::Forward],
            ..Plane::default()
        };
        queue(&plane, vec![head("chat")]);
        pieces(
            &plane,
            vec![vec![It::Attempt(ATT_RETRY, FC_RATE_LIMIT, 60)]],
        );
        plane
    };
    for caller_owned in [true, false] {
        let rig = ProbeEgress::answering(429);
        let egress = caller_rig::egress(&rig, caller_owned);
        for _ in 0..LIMITED {
            let _ = Box::pin(request_once(&egress, &limited())).await;
        }
        let next = limited();
        let _ = Box::pin(request_once(&egress, &next)).await;
        let reached: Vec<String> = next
            .targets
            .lock()
            .unwrap()
            .iter()
            .map(|(_, u, _)| u.clone())
            .collect();
        if caller_owned {
            assert_eq!(
                reached.first().map(String::as_str),
                Some("m0"),
                "another caller's rate-limited key benched nothing: the next caller reaches m0"
            );
        } else {
            assert!(
                reached.is_empty(),
                "control: the member's own rate-limited credential benches it: {reached:?}"
            );
        }
    }
}

/// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md section 3, streamed text): a screened unit holds a streamed answer
/// back one window at a time (`output_window_bytes`, in client bytes), screens the window's OUTPUT deltas as
/// one document led by the previous window's last delta (the overlap), and releases it; the END closes the
/// last window. A window the plane stated no OUTPUT for is screened as no document (its gates refuse it). A
/// unit without an output gate holds nothing and screens nothing.
#[tokio::test]
async fn a_streamed_answer_is_screened_one_window_at_a_time() {
    struct Screening {
        gates: bool,
        seen: Mutex<Vec<Option<Vec<u8>>>>,
    }
    impl Effects for Screening {
        fn emit(&self, _: u64, _: &[u8]) {}
        fn screens_output(&self) -> bool {
            self.gates
        }
        fn output_window(&self) -> u64 {
            10
        }
        fn screen_output<'s>(
            &'s self,
            output: Option<(Arc<str>, busbar_contract::secure::SecureVec)>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), SessionError>> + Send + 's>,
        > {
            self.seen
                .lock()
                .unwrap()
                .push(output.map(|(_, document)| document.as_slice().to_vec()));
            Box::pin(std::future::ready(Ok(())))
        }
    }
    let delta = |text: &str| busbar_contract::secure::SecureVec::from(text.as_bytes());
    let kind = || Arc::<str>::from("chat1.out");
    let effects = Screening {
        gates: true,
        seen: Mutex::default(),
    };
    let mut fed = super::Fed::default();

    // Six bytes of a ten byte window: held, nothing screened.
    fed.client
        .push(ToClient::Body(bytes::Bytes::from_static(b"data:a")));
    fed.window.state(kind(), delta("a\n"));
    assert!(!super::screened(&mut fed, &effects, false).await.unwrap());
    assert!(effects.seen.lock().unwrap().is_empty());

    // Twelve: the window is full, screened as its deltas in order, then released.
    fed.client
        .push(ToClient::Body(bytes::Bytes::from_static(b"data:b")));
    fed.window.state(kind(), delta("b\n"));
    assert!(super::screened(&mut fed, &effects, false).await.unwrap());
    assert_eq!(*effects.seen.lock().unwrap(), [Some(b"a\nb\n".to_vec())]);
    fed.client.clear(); // handed to the client
    fed.window.handed(&fed.client);

    // The END closes the last window, led by the previous window's last delta.
    fed.client
        .push(ToClient::Body(bytes::Bytes::from_static(b"c")));
    fed.client.push(ToClient::End);
    fed.window.state(kind(), delta("c\n"));
    assert!(super::screened(&mut fed, &effects, false).await.unwrap());
    assert_eq!(
        effects.seen.lock().unwrap().last(),
        Some(&Some(b"b\nc\n".to_vec()))
    );
    // Served: the END was screened already, nothing is screened twice.
    assert!(super::screened(&mut fed, &effects, true).await.unwrap());
    assert_eq!(effects.seen.lock().unwrap().len(), 2);

    // A full window the plane stated no OUTPUT for: no document reaches the gates (they refuse it).
    let mut silent = super::Fed::default();
    silent
        .client
        .push(ToClient::Body(bytes::Bytes::from(vec![b'x'; 10])));
    assert!(super::screened(&mut silent, &effects, false).await.unwrap());
    assert_eq!(effects.seen.lock().unwrap().last(), Some(&None));

    // Zero cost: a unit without an output gate holds nothing and screens nothing.
    let bare = Screening {
        gates: false,
        seen: Mutex::default(),
    };
    let mut unscreened = super::Fed::default();
    unscreened
        .client
        .push(ToClient::Body(bytes::Bytes::from_static(b"data:a")));
    assert!(super::screened(&mut unscreened, &bare, false)
        .await
        .unwrap());
    assert!(bare.seen.lock().unwrap().is_empty());
}

/// F4 (owner ruling R6.15 (ii), plane revision 4): on a screened streamed unit, a piece answer that states
/// F_ASK_PENDING (its client output is an ask the caller must answer) makes the window it is held in due at
/// once: screened (led by the overlap, not ended) and handed on, so the caller sees the ask it must answer
/// while the far end waits for that answer. The next answer without the word is held to a full window or the
/// END exactly as before (no second screen); a word stated 0 is the same as absent.
#[tokio::test]
async fn a_gated_streamed_ask_is_screened_at_once_then_windows_are_held_as_before() {
    // F_ASK_PENDING (plane revision 4), by number: the test states the rule before the item exists.
    const F_ASK_PENDING: u32 = 0x20F;
    struct Screening {
        seen: Mutex<Vec<Option<Vec<u8>>>>,
    }
    impl Effects for Screening {
        fn emit(&self, _: u64, _: &[u8]) {}
        fn screens_output(&self) -> bool {
            true
        }
        fn output_window(&self) -> u64 {
            1024
        }
        fn screen_output<'s>(
            &'s self,
            output: Option<(Arc<str>, busbar_contract::secure::SecureVec)>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), SessionError>> + Send + 's>,
        > {
            self.seen
                .lock()
                .unwrap()
                .push(output.map(|(_, document)| document.as_slice().to_vec()));
            Box::pin(std::future::ready(Ok(())))
        }
    }
    let delta = |text: &str| busbar_contract::secure::SecureVec::from(text.as_bytes());
    let kind = || Arc::<str>::from("mcp.out");
    let effects = Screening {
        seen: Mutex::default(),
    };
    let mut fed = super::Fed::default();

    // Progress, far below the window, the word stated 0 (= absent): held, nothing screened.
    fed.client.push(ToClient::Body(b"data:p".to_vec().into()));
    fed.window.state(kind(), delta("p\n"));
    super::ask_pending(&mut fed, &[(F_ASK_PENDING, FactVal::U(0))]);
    assert!(!super::screened(&mut fed, &effects, false).await.unwrap());
    assert!(effects.seen.lock().unwrap().is_empty());

    // The ask: the plane states the word beside it. The window is due at once and screened once, not ended.
    fed.client.push(ToClient::Body(b"data:ask".to_vec().into()));
    fed.window.state(kind(), delta("ask\n"));
    super::ask_pending(&mut fed, &[(F_ASK_PENDING, FactVal::U(1))]);
    assert!(super::screened(&mut fed, &effects, false).await.unwrap());
    assert_eq!(*effects.seen.lock().unwrap(), [Some(b"p\nask\n".to_vec())]);
    assert!(!fed.window.ended, "an ask's window is cut, never the last");
    fed.client.clear(); // handed to the client
    fed.window.handed(&fed.client);

    // The next piece without the word is held as before: no second screen.
    fed.client.push(ToClient::Body(b"data:q".to_vec().into()));
    fed.window.state(kind(), delta("q\n"));
    super::ask_pending(&mut fed, &[]);
    assert!(!super::screened(&mut fed, &effects, false).await.unwrap());
    assert_eq!(effects.seen.lock().unwrap().len(), 1);

    // The END closes the last window, led by the ask's window's last delta.
    fed.client.push(ToClient::End);
    assert!(super::screened(&mut fed, &effects, false).await.unwrap());
    assert_eq!(
        effects.seen.lock().unwrap().last(),
        Some(&Some(b"ask\nq\n".to_vec()))
    );
}

/// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md section 3, streamed text): a window refused after an earlier window was
/// released cannot become a fresh response (the client holds its head already). The refusal goes to the plane as
/// one REFUSAL on `piece(FROM_UPSTREAM, P_ERROR)`, the plane's in-dialect error event ends the stream, the refused
/// window never reaches the client and the far end is read no further. What was released stays released, and
/// the member stays served.
#[test]
fn a_window_refused_after_an_earlier_one_was_released_ends_the_stream_with_the_planes_error_event()
{
    use busbar_plugin_sdk::fail::refused::R_POLICY;
    const TEXT: &str = "the request was refused by policy";
    struct Screened {
        tap: Arc<Tap>,
        screens: Mutex<u32>,
    }
    impl Effects for Screened {
        fn emit(&self, _: u64, _: &[u8]) {}
        fn client(&self) -> Option<&dyn ClientSink> {
            Some(&*self.tap)
        }
        fn screens_output(&self) -> bool {
            true
        }
        fn output_window(&self) -> u64 {
            1
        }
        fn screen_output<'s>(
            &'s self,
            _: Option<(Arc<str>, busbar_contract::secure::SecureVec)>,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<(), SessionError>> + Send + 's>,
        > {
            let mut screens = self.screens.lock().unwrap();
            *screens += 1;
            // The first window is allowed and released; the second is refused.
            let verdict = if *screens == 1 {
                Ok(())
            } else {
                Err(SessionError::HookRefused(crate::refusal::ClientRefusal {
                    status: 403,
                    code: R_POLICY,
                    text: std::borrow::Cow::Borrowed(TEXT),
                }))
            };
            Box::pin(std::future::ready(verdict))
        }
    }
    let plane = forwarding();
    queue(&plane, vec![head("one")]);
    pieces(
        &plane,
        vec![
            vec![
                It::Respond(200),
                It::Header("content-type", b"text/event-stream"),
            ],
            vec![It::Body(b"data: safe\n\n")],
            vec![It::Body(b"data: secret\n\n")],
            vec![It::Body(b"event: error\n\n"), It::End],
        ],
    );
    let mut members = walk(&["a"]);
    let (mut far, tap, seen) = streamer(vec![(
        200,
        vec![
            Ok(Chunk::Body(b"1".to_vec())),
            Ok(Chunk::Body(b"2".to_vec())),
            Ok(Chunk::Body(b"3".to_vec())),
        ],
    )]);
    let effects = Screened {
        tap: Arc::clone(&tap),
        screens: Mutex::new(0),
    };
    let mut task = begin(&plane);
    let out = run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &effects,
    )
    .expect("the stream ends in dialect: no fresh refusal once the head went out");
    assert_eq!(flags_fed(&plane), vec![P_HEAD, P_BODY, P_BODY, P_ERROR]);
    let mut refusal = busbar_plugin_sdk::records::Reply::new();
    busbar_ports::codec::plane::encode_refusal(&mut refusal, 403, R_POLICY, TEXT).unwrap();
    assert_eq!(
        plane.piece_log.lock().unwrap()[3].3,
        refusal.as_bytes(),
        "the gate's refusal, as one REFUSAL record for the plane to render in-stream"
    );
    let got = tap.got.lock().unwrap().clone();
    assert!(matches!(got[0], ToClient::Head { status: 200, .. }));
    assert_eq!(
        &got[1..],
        &[
            ToClient::Body(bytes::Bytes::from_static(b"data: safe\n\n")),
            ToClient::Body(bytes::Bytes::from_static(b"event: error\n\n")),
            ToClient::End
        ],
        "the released window stays, the refused one never goes out, the error event ends the stream"
    );
    assert_eq!(
        seen.lock().unwrap().len(),
        2,
        "the far end is read no further"
    );
    assert!(matches!(out, Attempted::Served { attempts: 1, .. }));
    assert_eq!(members.served, vec!["a"]);
    assert_eq!(*effects.screens.lock().unwrap(), 2);
}

/// An output gate that refuses every window it is shown, and what the money was shown of the session's usage.
struct RefusingGate {
    tap: Arc<Tap>,
    screens: Mutex<u32>,
    observed: Mutex<Vec<Vec<crate::plane_driver::usage::Reported>>>,
}

impl Effects for RefusingGate {
    fn emit(&self, _: u64, _: &[u8]) {}
    fn client(&self) -> Option<&dyn ClientSink> {
        Some(&*self.tap)
    }
    fn screens_output(&self) -> bool {
        true
    }
    fn output_window(&self) -> u64 {
        1
    }
    fn screen_output<'s>(
        &'s self,
        _: Option<(Arc<str>, busbar_contract::secure::SecureVec)>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), SessionError>> + Send + 's>>
    {
        *self.screens.lock().unwrap() += 1;
        Box::pin(std::future::ready(Err(SessionError::HookRefused(
            crate::refusal::ClientRefusal {
                status: 403,
                code: busbar_plugin_sdk::fail::refused::R_POLICY,
                text: std::borrow::Cow::Borrowed("the request was refused by policy"),
            },
        ))))
    }
    fn observed_usage(&self, usage: &crate::plane_driver::usage::SessionUsage) {
        self.observed.lock().unwrap().push(usage.last().to_vec());
    }
}

/// A streamed answer whose first window (one byte) its output gate refuses, the far end having reported
/// seven output tokens with it: the walk's end, the plane, the client tap, the far end's reads, the gate.
fn first_window_refused() -> (
    Result<Attempted, SessionError>,
    Plane,
    Arc<Tap>,
    Seen,
    RefusingGate,
) {
    let plane = Plane {
        classes: &["text_tokens_out"],
        ..forwarding()
    };
    queue(&plane, vec![head("one")]);
    pieces(
        &plane,
        vec![
            vec![
                It::Respond(200),
                It::Header("content-type", b"text/event-stream"),
            ],
            vec![
                It::Usage("text_tokens_out", 7),
                It::Body(b"data: secret\n\n"),
            ],
            vec![It::Body(b"data: more\n\n")],
            vec![It::End],
        ],
    );
    let mut members = walk(&["a"]);
    let (mut far, tap, seen) = streamer(vec![(
        200,
        vec![
            Ok(Chunk::Body(b"1".to_vec())),
            Ok(Chunk::Body(b"2".to_vec())),
            Ok(Chunk::Body(b"3".to_vec())),
        ],
    )]);
    let gate = RefusingGate {
        tap: Arc::clone(&tap),
        screens: Mutex::new(0),
        observed: Mutex::new(Vec::new()),
    };
    let out = {
        let mut task = begin(&plane);
        run_attempts(
            &mut task,
            &Wants::default(),
            "chat",
            "m",
            &mut members,
            &mut far,
            &gate,
        )
    };
    assert_eq!(members.served, vec!["a"], "the member answered: it served");
    (out, plane, tap, seen, gate)
}

/// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md section 3): a stream refused in its first window, before anything
/// went to the client, is the unit's answer: `Attempted::Blocked` at the gate's own status, which the plane
/// renders as a whole response in the caller's dialect. The held window is dropped (the client tap got
/// nothing, not even the head), no in-stream error event is asked of the plane, and the far end is read no
/// further.
#[test]
fn a_stream_refused_in_its_first_window_is_the_units_answer_and_the_far_end_is_read_no_further() {
    let (out, plane, tap, seen, gate) = first_window_refused();
    match out {
        Ok(Attempted::Blocked {
            refusal,
            member,
            attempts,
        }) => {
            assert_eq!(refusal.status, 403, "the gate's own status");
            assert_eq!(refusal.code, busbar_plugin_sdk::fail::refused::R_POLICY);
            assert_eq!(&*member, "a");
            assert_eq!(attempts, 1);
        }
        other => panic!("a refused first window is Attempted::Blocked, got {other:?}"),
    }
    assert!(
        tap.got.lock().unwrap().is_empty(),
        "nothing of the refused answer reaches the client"
    );
    assert_eq!(
        flags_fed(&plane),
        vec![P_HEAD, P_BODY],
        "no in-stream error event and no further piece"
    );
    assert_eq!(
        seen.lock().unwrap().len(),
        1,
        "the far end is read no further"
    );
    assert_eq!(*gate.screens.lock().unwrap(), 1, "screened once");
}

/// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md section 3), money: a stream blocked in its first window was still
/// answered by its upstream, so the money is the usage observed up to the block: the seven output tokens the
/// far end reported with the refused window reached the money before the walk ended in `Blocked`.
#[test]
fn a_stream_blocked_in_its_first_window_bills_the_usage_observed_so_far() {
    let (out, _, _, _, gate) = first_window_refused();
    assert!(
        matches!(out, Ok(Attempted::Blocked { .. })),
        "blocked, not an error before money: {out:?}"
    );
    let observed = gate.observed.lock().unwrap();
    assert_eq!(
        observed.last().map(Vec::as_slice),
        Some(
            &[crate::plane_driver::usage::Reported {
                class: "text_tokens_out".into(),
                source: crate::plane_driver::usage::SRC_REPORTED,
                amount: 7_000_000,
                scale: crate::plane_driver::usage::LEDGER_SCALE,
            }][..]
        ),
        "the usage reported with the refused window is what the money was shown"
    );
}

/// OUTPUT-GATE-COVERAGE: a unit whose selection holds an output gate, shared with the carrier's and the duplex
/// relay's tests. Its gate allows a window whose output document was stated and refuses one with none (as a gate
/// granted the content that cannot be lent it does); every screen is logged (`None` = no document). `client` is
/// the caller's side where the test has one; `window` the gate's `output_window_bytes`.
pub(crate) struct Gated<'a> {
    client: Option<&'a dyn ClientSink>,
    window: u64,
    screened: Mutex<Vec<Option<Vec<u8>>>>,
}

impl<'a> Gated<'a> {
    pub(crate) fn new(client: Option<&'a dyn ClientSink>, window: u64) -> Self {
        Self {
            client,
            window,
            screened: Mutex::new(Vec::new()),
        }
    }

    /// Every output document the gate was shown, in order (`None` = none stated).
    pub(crate) fn screened(&self) -> Vec<Option<Vec<u8>>> {
        self.screened.lock().unwrap().clone()
    }
}

impl Effects for Gated<'_> {
    fn emit(&self, _: u64, _: &[u8]) {}
    fn client(&self) -> Option<&dyn ClientSink> {
        self.client
    }
    fn screens_output(&self) -> bool {
        true
    }
    fn output_window(&self) -> u64 {
        self.window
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

/// OUTPUT-GATE-COVERAGE (pm/OUTPUT-GATE-DESIGN.md sections 3, 4, fail closed): the reply to an exchange the plane
/// opened while it read the first (UP_NEW, a follow exchange) is content of the same answer. Once a window was
/// refused in-stream (an earlier one released, the plane's error event handed on), the unit's screening has not
/// ended: no follow exchange is opened and nothing of its reply reaches the client past the output gate.
#[test]
fn gated_unit_follow_exchange_reply_never_reaches_the_client_past_the_gate() {
    let plane = forwarding();
    queue(&plane, vec![head("one")]);
    pieces(
        &plane,
        vec![
            vec![
                It::Respond(200),
                It::Header("content-type", b"text/event-stream"),
            ],
            // The first window, stated, and a follow exchange opened beside it.
            vec![
                It::Body(b"data: safe\n\n"),
                It::Output(b"safe"),
                It::UpNew(1, 0, 0),
                It::UpMethod("POST"),
                It::UpPath("/more"),
            ],
            // The second window, stated not at all: refused in-stream.
            vec![It::Body(b"data: secret\n\n")],
            // The plane's in-dialect error event for the refusal.
            vec![It::Body(b"event: error\n\n")],
            // The follow exchange's reply, were it opened: head, body, end.
            vec![],
            vec![It::Body(b"data: follow\n\n")],
            vec![It::End],
        ],
    );
    let mut members = walk(&["a"]);
    let (mut far, tap, _) = streamer(vec![
        (
            200,
            vec![
                Ok(Chunk::Body(b"1".to_vec())),
                Ok(Chunk::Body(b"2".to_vec())),
            ],
        ),
        (200, vec![Ok(Chunk::Body(b"3".to_vec()))]),
    ]);
    let gate = Gated::new(Some(&*tap as &dyn ClientSink), 1);
    let mut task = begin(&plane);
    let out = run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &gate,
    );
    assert_eq!(
        gate.screened(),
        [Some(b"safe".to_vec()), None],
        "the first window allowed, the second refused"
    );
    let got = tap.got.lock().unwrap().clone();
    assert!(
        !got.contains(&ToClient::Body(bytes::Bytes::from_static(
            b"data: follow\n\n"
        ))),
        "the follow exchange's reply never reaches the client past the gate: {got:?}"
    );
    assert!(!got.contains(&ToClient::Body(bytes::Bytes::from_static(
        b"data: secret\n\n"
    ))));
    assert_eq!(
        flags_fed(&plane),
        vec![P_HEAD, P_BODY, P_BODY, P_ERROR],
        "no follow exchange is opened once a window was refused"
    );
    assert!(matches!(out, Ok(Attempted::Served { .. })), "{out:?}");
}

/// The upstream END of one reply closes its output window, not screening for the unit: a follow
/// exchange's reply gets its own gate call before any of its content reaches the client. The client
/// END is the response's only one (`Once`), so the plane states it with the follow reply's content;
/// refused, that END is dropped with it and the plane's in-stream refusal ends the response.
#[test]
fn gated_unit_follow_exchange_after_end_screens_its_reply() {
    let plane = forwarding();
    queue(&plane, vec![head("one")]);
    pieces(
        &plane,
        vec![
            vec![It::Respond(200)],
            vec![
                It::Body(b"safe"),
                It::Output(b"safe"),
                It::UpNew(1, 0, 0),
                It::UpMethod("POST"),
                It::UpPath("/more"),
            ],
            // The first reply ends upstream; the client response goes on.
            vec![],
            // Follow exchange HEAD, then its content with no OUTPUT stated.
            vec![],
            vec![It::Body(b"secret"), It::End],
            // The plane renders the gate's refusal in the already-started answer.
            vec![It::Body(b"event: error\n\n"), It::End],
        ],
    );
    let mut members = walk(&["a"]);
    let (mut far, tap, _) = streamer(vec![
        (200, vec![Ok(Chunk::Body(b"first".to_vec()))]),
        (200, vec![Ok(Chunk::Body(b"follow".to_vec()))]),
    ]);
    let gate = Gated::new(
        Some(&*tap as &dyn ClientSink),
        crate::config::DEFAULT_OUTPUT_WINDOW_BYTES,
    );
    let mut task = begin(&plane);
    let out = run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        &mut far,
        &gate,
    );
    assert_eq!(far.replies.len(), 0, "both exchanges were opened");
    assert_eq!(
        gate.screened(),
        [Some(b"safe".to_vec()), None],
        "the first END must not bypass screening of the follow reply (pieces fed: {:?}, client got: {:?}, out: {:?})",
        plane.piece_log.lock().unwrap().iter().map(|(from, exchange, flags, _)| (*from, *exchange, *flags)).collect::<Vec<_>>(),
        tap.got.lock().unwrap(),
        out,
    );
    assert_eq!(
        *tap.got.lock().unwrap(),
        vec![
            ToClient::Head {
                status: 200,
                fields: vec![]
            },
            ToClient::Body(bytes::Bytes::from_static(b"safe")),
            ToClient::Body(bytes::Bytes::from_static(b"event: error\n\n")),
            ToClient::End,
        ],
        "only the allowed first reply and the rendered refusal reach the client"
    );
    let fed: Vec<_> = plane
        .piece_log
        .lock()
        .unwrap()
        .iter()
        .map(|(from, exchange, flags, _)| (*from, *exchange, *flags))
        .collect();
    assert_eq!(
        fed,
        vec![
            (FROM_UPSTREAM, 0, P_HEAD),
            (FROM_UPSTREAM, 0, P_BODY),
            (FROM_UPSTREAM, 0, P_END),
            (FROM_UPSTREAM, 1, P_HEAD),
            (FROM_UPSTREAM, 1, P_BODY),
            (FROM_UPSTREAM, 1, P_ERROR),
        ],
        "the refused body belongs to the follow exchange after the first END"
    );
    assert!(matches!(out, Ok(Attempted::Served { .. })), "{out:?}");
}

/// 0x103 was the client output cap (`W_MAX_TOKENS`): retired, never reused; core reads no want of that number.
fn retired_want() -> u32 {
    busbar_plugin_sdk::plane::RETIRED_VALUES
        .iter()
        .find(|(name, _)| *name == "W_MAX_TOKENS")
        .map(|(_, number)| *number)
        .expect("W_MAX_TOKENS is on the plane retired list")
}

/// C-45: one session's unit on the real money, admitted at a session fee of [`Self::FEE`], its books the
/// production [`UnitBooks`](crate::plane_driver::port_serve::UnitBooks).
pub(crate) struct SessionMoney {
    gov: Arc<crate::governance::GovState>,
    cost: Arc<crate::cost::CostBasis>,
    money: Arc<crate::plane_driver::PlaneMoney>,
    admitted: crate::plane_driver::request_admission::AdmittedRequest,
    /// The native listener's terminal, where the unit was admitted on one.
    slot: Option<Arc<crate::plane_driver::port_billing::NativeOrdinaryTerminalSlot>>,
    port: crate::plane_driver::port_money::PortMoney,
    ctx: crate::teller::UnitCtx,
    _invocation: crate::host_services::NativeInvocationAdmission,
    _lease: crate::limits::process_admission::RequestLease,
}

impl SessionMoney {
    /// `fees.per_session`, in cents.
    pub(crate) const FEE: i64 = 5;
    /// What 70 `text_tokens_in` cost, in cents.
    pub(crate) const SEVENTY_TOKENS: i64 = 7;
    const ARRIVED: u64 = 1_700_000_000;

    /// `native`: admitted and settled as the native listener does (its ordinary terminal slot), else as the
    /// port mount does (`settle_end`).
    pub(crate) async fn new(native: bool) -> Self {
        use crate::host_services::{
            InvocationContext, KernelServices, Nest, NestDone, NestRoute, ServingGeneration,
        };
        use crate::limits::process_admission::{AdmissionClass, ProcessAdmission};
        use crate::plane_driver::port_billing::NativeOrdinaryTerminalSlot;
        use crate::plane_driver::request_admission::{RequestAllocation, RequestRoutes};
        use crate::plane_driver::{CoreAudit, EndPost, FeeRefund, MoneySeam, PlaneMoney};
        use crate::upstreams::{
            ConfiguredUpstreams, ProgramPin, StdioCommand, UpstreamDef, UpstreamTls,
        };
        use busbar_contract::plane::PER_SESSION;
        use busbar_contract::records::{ScopeRef, VirtualKey};
        use std::collections::BTreeMap;

        struct NoChildren;
        impl NestRoute for NoChildren {
            fn nest(&self, _: InvocationContext, _: Nest, _: NestDone) {
                panic!("the fixture does not nest");
            }
        }
        struct NoPost;
        impl EndPost for NoPost {
            fn post(&self, _: &crate::teller::UnitCtx, _: crate::teller::Ended) {}
        }

        let fees = crate::config::PlaneFeesMap::from([(
            "seat".to_string(),
            busbar_kernel_ledger::cost::PlaneFees {
                per_request: 0,
                per_session: Self::FEE,
            },
        )]);
        let card = BTreeMap::from([(
            "m".to_string(),
            crate::config::RateEntryCfg::of([("text_tokens_in", 1_000_000)]),
        )]);
        let cost = Arc::new(
            crate::cost::CostBasis::resolve_parts(Some(&card), 0, &Default::default())
                .with_plane_fees(&fees),
        );
        let key = Arc::new(VirtualKey {
            id: "k".into(),
            enabled: true,
            allowed_scopes: Some(vec![ScopeRef {
                kind: "server".into(),
                value: crate::plane_grants::grant::ALL_ITEMS.into(),
            }]),
            ..Default::default()
        });
        let definition = Arc::new(UpstreamDef {
            name: "command".into(),
            resource: None,
            allow_private: false,
            insecure_transport: None,
            url: None,
            command: Some(StdioCommand {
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
        });
        let routes = RequestRoutes::new("seat", Some(Arc::from("server")), None, None)
            .unwrap()
            .with_registrations(Arc::new(ConfiguredUpstreams::from_definitions(
                [(definition.name.clone(), definition)].into(),
            )))
            .unwrap();
        let core = Arc::new(KernelServices::new());
        let caller = busbar_contract::services::Caller::for_test(
            Arc::from("seat"),
            busbar_contract::kinds::codes::KindCode::Plane,
        );
        let invocation = core.admit_native_invocation(&caller).unwrap();
        assert!(core.units().pre_admitted_for(
            1,
            &caller,
            crate::host_units::UnitRecord {
                principal: Some(key),
                depth: 0,
                delegate: None,
            }
        ));
        let generation = Arc::new(ServingGeneration::new(core, Arc::new(NoChildren)));
        let context = InvocationContext::new(generation, caller, 1).unwrap();
        let receipt = RequestAllocation::new(context.clone(), cost.clone(), Self::ARRIVED)
            .unwrap()
            .registration(&routes, None, "command")
            .unwrap();
        let gov = Arc::new(
            crate::governance::GovState::new_with_core(crate::real_store::core().await, None, None)
                .await
                .unwrap(),
        );
        let money = Arc::new(PlaneMoney::new(gov.clone(), Arc::new(NoPost)));
        let lease = ProcessAdmission::new(0)
            .try_enter(AdmissionClass::Data)
            .unwrap();
        let slot = native
            .then(|| NativeOrdinaryTerminalSlot::reserve(&context, &lease.storage()).unwrap());
        let classes: Arc<[String]> =
            Arc::from(vec!["text_tokens_in".to_string(), PER_SESSION.to_string()]);
        let fee = FeeRefund::PlaneFeeUnits(Arc::from(vec![1]));
        let request = receipt.begin().unwrap();
        let admitted = match &slot {
            Some(slot) => money.admit_existing_ordinary(request, slot, classes.clone(), fee),
            None => money.admit_existing(request, classes.clone(), fee),
        }
        .unwrap();
        let ctx = crate::teller::UnitCtx {
            call: busbar_contract::caps::CallId::UNBOUND,
            key: admitted.unit(),
            origin: busbar_contract::caps::OriginKind::Client,
            session: None,
            generation: crate::registry::Generation::FIRST,
            admin_listener: false,
            kernel_verb_only: false,
        };
        money.served(&ctx, "m", "p");
        let port = crate::plane_driver::port_money::PortMoney::new(
            money.clone(),
            classes,
            Arc::new(CoreAudit),
        );
        let rig = Self {
            gov,
            cost,
            money,
            admitted,
            slot,
            port,
            ctx,
            _invocation: invocation,
            _lease: lease,
        };
        assert_eq!(rig.spent().await, Self::FEE, "admission holds the fee");
        rig
    }

    pub(crate) fn books(&self) -> crate::plane_driver::port_serve::UnitBooks<'_> {
        crate::plane_driver::port_serve::UnitBooks::new(&self.port, &self.ctx, Some("k"))
    }

    async fn spent(&self) -> i64 {
        let total = crate::governance::WINDOW_TOTAL;
        self.gov
            .derived_bucket_usage_async(&self.cost, "k", total, true, Self::ARRIVED)
            .await
            .expect("usage")
            .spend_cents
    }

    /// The unit's end, its caller answered `caller_status`: what its key was charged, in cents.
    pub(crate) async fn settle(self, caller_status: u32) -> i64 {
        match &self.slot {
            Some(slot) => {
                let end = crate::plane_driver::UnitEnd {
                    caller_status,
                    cut: false,
                    refused_unspent: false,
                };
                slot.request_terminal(&self.admitted, end).unwrap();
                assert!(self.money.drive_ordinary_terminal_cold(slot).unwrap());
            }
            None => self.money.settle_end(self.ctx.key, caller_status),
        }
        self.spent().await
    }
}

fn message_route() -> crate::plane_driver::UnitRoute {
    crate::plane_driver::UnitRoute {
        member_set: caller_rig::POOL.into(),
        wants_stream: true,
        ..Default::default()
    }
}

/// C-45: one caller's message session over `egress`, from its 101 to its far end's close. `false` = the walk
/// had no member to give it.
async fn message_session_served(egress: &crate::plane_driver::Egress) -> bool {
    use crate::plane_driver::route::{FarEnd, OutboundRequest, Pick, RIDE_MESSAGES};
    let token = caller_rig::token();
    let far = egress.unit(message_route());
    if !matches!(far.member(&token, 1).await, Pick::Member { .. }) {
        return false;
    }
    let handshake = OutboundRequest {
        need: RIDE_MESSAGES,
        verb: b"GET".to_vec(),
        target: b"/chat".to_vec(),
        ..OutboundRequest::default()
    };
    assert!(far.send(&token, handshake).await, "the handshake is sent");
    let head = far.next(&token).await.expect("the far end's answer");
    assert_eq!(head.status.map(|(code, _)| code), Some(101));
    let close = far.next(&token).await.expect("the far end's close");
    assert!(close.last && close.cut, "the session ended on a cut");
    true
}

/// C-45: a close frame the far end sent is never charged to its member, whatever its code: however often one
/// caller meets one, the member every caller shares is not benched (the production breaker). What core detects
/// itself is charged as before, and the next caller finds the member benched: a connection that broke (no code),
/// the codes a transport states for a failure it detected (1002, 1006), and core's own time limit.
#[tokio::test]
async fn a_close_the_far_end_sent_never_benches_the_member_and_a_failure_core_detects_does() {
    use crate::plane_driver::far_end::tests::ProbeEgress;
    for code in [
        1000, 1001, 1003, 1005, 1007, 1008, 1009, 1011, 1012, 1013, 1014, 3000, 4999,
    ] {
        let rig = ProbeEgress::closing_with(Some(code), false);
        let egress = caller_rig::egress(&rig, false);
        for session in 1..=10 {
            assert!(
                message_session_served(&egress).await,
                "close code {code}: session {session} still reaches the member"
            );
        }
    }
    for (code, silent) in [
        (None, false),
        (Some(1002), false),
        (Some(1006), false),
        (None, true),
    ] {
        let rig = ProbeEgress::closing_with(code, silent);
        let egress = caller_rig::egress(&rig, false);
        assert!(message_session_served(&egress).await, "{code:?} {silent}");
        assert!(
            !message_session_served(&egress).await,
            "close code {code:?}, silent {silent}: the member is benched"
        );
    }
}

/// C-45: a tripped member's one recovery probe is a session its far end closes with 1008. The probe is resolved,
/// never left in flight: the member answered it, so two callers are given the member at once after it.
#[tokio::test]
async fn a_recovery_probe_whose_far_end_closes_it_is_resolved() {
    use crate::plane_driver::far_end::tests::ProbeEgress;
    use crate::plane_driver::route::{FarEnd, Pick};
    let token = caller_rig::token();
    let rig = ProbeEgress::closing_with(Some(1008), false);
    let egress = caller_rig::egress_on(&rig, false, true);
    {
        let probe = egress.unit(message_route());
        assert!(matches!(probe.member(&token, 1).await, Pick::Member { .. }));
        let second = egress.unit(message_route());
        assert!(
            !matches!(second.member(&token, 1).await, Pick::Member { .. }),
            "half open: one probe at a time"
        );
    }
    assert!(message_session_served(&egress).await, "the probe runs");
    let (one, two) = (egress.unit(message_route()), egress.unit(message_route()));
    for far in [&one, &two] {
        assert!(
            matches!(far.member(&token, 1).await, Pick::Member { .. }),
            "the probe was resolved: the member is closed to no caller"
        );
    }
}
