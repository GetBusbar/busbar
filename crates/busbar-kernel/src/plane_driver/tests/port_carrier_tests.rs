// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF §8.6 CHANNEL, EX_MSG, WAKE_AT, DETACH, SIGNAL (PLANE-CARRIER): the exchange-to-upstream map, and the session
//! loop that keeps a session with a held channel, a wake time or a DETACH alive and delivers what happens to it.
//! The plane is scripted and the channels are fakes whose attachments the test feeds; the session is a future the
//! test drives to its end on a runtime of its own, as the request's task drives it in production.

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use busbar_plugin_sdk::host_side::caller::{BoxFut, Caller};
use busbar_plugin_sdk::plane::{
    CARRIER_STDIO, CH_FRAME_NDJSON, FROM_CORE, FROM_UPSTREAM, MSG_ASK, P_CHANNEL, P_ERROR, P_FIN,
    P_SIGNAL, P_TEXT, P_TIMER,
};
use busbar_plugin_sdk::records::Records;
use busbar_ports::plane::{PlaneIn, PlaneOut, TargetIn};
use busbar_ports::PortError;
use tokio::sync::mpsc;

use super::{ExchangeUpstreams, Mapped, PortCarrier};
use crate::channels::link::Link;
use crate::channels::signals::SignalRegistry;
use crate::channels::{Attachment, ChannelMsg, ChannelReq, UpstreamChannels};
use crate::plane_driver::port_intents::{IntentHost, Looked, Namespace, Resolver, WorkOutcome};
use crate::plane_driver::port_money::AuditRow;
use crate::plane_driver::port_serve::{run_session, Books, Drive, Ran};
use crate::plane_driver::port_session::{
    finish, Calls, Effects, MediaRule, SessionEnding, SessionError, ToClient, Violation,
};
use crate::plane_driver::port_upstream::{Candidate, Failure, Members, Wants};
use crate::plane_driver::usage::{Ending, SessionUsage};
use crate::plugin_records::{CommitOp, CommitOutcome, RecordsDenied, Scope};
use crate::refusal::CoreRefusals;
use crate::upstreams::{ProgramPin, StdioCommand, UpstreamDef, UpstreamTls, Upstreams};

const INSTANCE: u64 = 7;

fn def(name: &str) -> Arc<UpstreamDef> {
    Arc::new(UpstreamDef {
        resource: None,
        allow_private: false,
        insecure_transport: None,
        name: name.into(),
        url: None,
        command: Some(StdioCommand {
            argv: vec!["/bin/member".into()],
            env: Vec::new(),
            cwd: None,
            pin: ProgramPin::Unpinned,
            idle_s: 300,
        }),
        tls: UpstreamTls {
            pin_spki: Vec::new(),
            client_identity: None,
            trust: None,
        },
        auth: None,
    })
}

struct Table(HashMap<String, Arc<UpstreamDef>>);

impl Upstreams for Table {
    fn get(&self, name: &str) -> Option<Arc<UpstreamDef>> {
        self.0.get(name).cloned()
    }
}

fn table(names: &[&str]) -> Arc<Table> {
    Arc::new(Table(
        names.iter().map(|n| ((*n).to_owned(), def(n))).collect(),
    ))
}

fn candidate(name: &str) -> Candidate {
    Candidate {
        member_set: "pool".into(),
        qualified_member: "fixture-member".into(),
        identity: crate::plane_driver::port_upstream::TargetIdentity::Registration,
        resource: None,
        upstream: name.into(),
        provider: "{}".into(),
        base_path: "".into(),
        flags: 0,
        params: Vec::new(),
    }
}

#[test]
fn an_exchange_goes_to_the_upstream_it_was_bound_to_else_the_current_target() {
    let map = ExchangeUpstreams::new(table(&["a", "b"]));
    assert!(map.of(1).is_none(), "no target yet");
    map.point("a");
    assert_eq!(&*map.of(1).unwrap().name, "a");
    map.bind(2, "b");
    assert_eq!(&*map.of(2).unwrap().name, "b");
    assert_eq!(
        &*map.of(1).unwrap().name,
        "a",
        "the others follow the current target"
    );
    map.point("missing");
    assert!(
        map.of(1).is_none(),
        "a name the table does not know attaches nothing"
    );
    assert_eq!(&*map.of(2).unwrap().name, "b");
}

#[test]
fn a_forward_that_pins_a_member_names_the_target_before_any_pick() {
    let map = ExchangeUpstreams::new(table(&["a"]));
    map.point_wanted(&Wants::default());
    assert!(map.of(1).is_none(), "no W_UPSTREAM, no target");
    map.point_wanted(&Wants {
        upstream: Some("a".into()),
        ..Wants::default()
    });
    assert_eq!(&*map.of(9).unwrap().name, "a");
}

#[derive(Default)]
struct Picks {
    queue: VecDeque<Candidate>,
    said: Vec<String>,
}

impl Members for Picks {
    async fn next(&mut self, _: &Wants) -> Option<Candidate> {
        self.queue.pop_front()
    }
    fn declined(&mut self, member: &Candidate) {
        self.said.push(format!("declined {}", member.upstream));
    }
    fn failed(&mut self, member: &Candidate, _: &Failure) {
        self.said.push(format!("failed {}", member.upstream));
    }
    fn served(&mut self, member: &Candidate) {
        self.said.push(format!("served {}", member.upstream));
    }
}

#[test]
fn the_walks_pick_becomes_exchange_zeros_upstream_and_every_verdict_still_reaches_the_walk() {
    let map = ExchangeUpstreams::new(table(&["a", "b"]));
    let mut picks = Picks {
        queue: VecDeque::from([candidate("a"), candidate("b")]),
        said: Vec::new(),
    };
    let wants = Wants::default();
    {
        let mut mapped = Mapped::new(&mut picks, &map);
        let a = finish(mapped.next(&wants)).unwrap();
        assert_eq!(&*map.of(0).unwrap().name, "a");
        mapped.declined(&a);
        let b = finish(mapped.next(&wants)).unwrap();
        assert_eq!(&*map.of(0).unwrap().name, "b", "the walk moved on");
        assert_eq!(
            &*map.of(5).unwrap().name,
            "b",
            "and so did the current target"
        );
        mapped.failed(
            &b,
            &Failure {
                verdict: 1,
                class: 0,
                retry_after_s: 0,
            },
        );
        mapped.served(&b);
        assert!(finish(mapped.next(&wants)).is_none());
    }
    assert_eq!(
        picks.said,
        ["declined a", "failed b", "served b"],
        "the wrapper passes every verdict through"
    );
}

/// The media declaration (D_ROUTE_MEDIA) every route of the test plane and seat states: one accept and its
/// mirrored remote leg.
const CALL: busbar_ports::plane::RouteMedia = busbar_ports::plane::RouteMedia {
    accepts: 1,
    flags: busbar_plugin_sdk::plane::MS_REMOTE | busbar_plugin_sdk::plane::MS_MIRROR_ONLY,
};

// ---- the session loop -------------------------------------------------------------------------------------------

#[derive(Clone)]
enum It {
    Respond(u16),
    Body(&'static [u8]),
    End,
    Finish,
    Channel,
    ExMsg(u32, u32, &'static [u8]),
    WakeAt(u64),
    Detach(u64),
    /// DETACH with its ttl and its own key.
    DetachKey(u64, &'static [u8]),
    Output(&'static [u8]),
    Forward,
    UpNew(u32),
    UpMethod(&'static str),
    UpPath(&'static str),
    UpBody(&'static [u8]),
    UpEnd,
    /// RENDEZVOUS(RV_ACCEPT) on exchange 3 with the caller's offer.
    Rendezvous,
    /// WORK(WORK_OPEN) with its target and run lifetime.
    WorkOpen,
    /// USAGE of a class the plane declares ([`Plane::classes`]), reported.
    Usage(&'static str, u64),
}

fn play(items: &[It], sink: &mut dyn FnMut(PlaneOut<'_>)) {
    for it in items {
        sink(match it {
            It::Respond(status) => PlaneOut::Respond { status: *status },
            It::Body(b) => PlaneOut::Body(b),
            It::End => PlaneOut::End,
            It::Finish => PlaneOut::Finish,
            It::Channel => PlaneOut::Channel {
                exchange: 1,
                carrier: CARRIER_STDIO,
                flags: 0,
                framing: CH_FRAME_NDJSON,
                key: "k",
                head: Records::new(&[]),
            },
            It::ExMsg(exchange, flags, bytes) => PlaneOut::ExMsg {
                exchange: *exchange,
                flags: *flags,
                stream: 0,
                bytes,
            },
            It::WakeAt(ns) => PlaneOut::WakeAt(*ns),
            It::Output(bytes) => PlaneOut::Output {
                content_type: "test.output",
                bytes,
            },
            It::Detach(ttl_s) => PlaneOut::Detach {
                ttl_s: *ttl_s,
                flags: 0,
                key: b"k",
            },
            It::DetachKey(ttl_s, key) => PlaneOut::Detach {
                ttl_s: *ttl_s,
                flags: 0,
                key,
            },
            It::Forward => PlaneOut::Forward { stream: false },
            It::UpNew(exchange) => PlaneOut::UpNew {
                exchange: *exchange,
                carrier: busbar_plugin_sdk::plane::CARRIER_DEFAULT,
                outbound: busbar_plugin_sdk::plane::OUTBOUND_DEFAULT,
            },
            It::UpMethod(method) => PlaneOut::UpMethod(method),
            It::UpPath(path) => PlaneOut::UpPath(path),
            It::UpBody(bytes) => PlaneOut::UpBody(bytes),
            It::UpEnd => PlaneOut::UpEnd,
            It::Rendezvous => PlaneOut::Rendezvous {
                exchange: 3,
                flags: busbar_plugin_sdk::plane::RV_ACCEPT,
                description: "caller-offer",
            },
            It::WorkOpen => PlaneOut::Work {
                check: 9,
                op: busbar_plugin_sdk::plane::WORK_OPEN,
                target: Some("/poll"),
                reference: None,
                lifetime_s: Some(3_600),
            },
            It::Usage(class, amount) => PlaneOut::Ledger {
                thing: class,
                total_micros: *amount * 1_000_000,
            },
        });
    }
}

struct Live;

/// The pieces the plane was handed, one entry per call.
type PieceLog = Mutex<Vec<(u32, u32, u32, Vec<u8>)>>;

#[derive(Default)]
struct Plane {
    request: Vec<It>,
    /// What `upstream` answers (exchange 0); empty = the plane is no upstream's.
    upstream: Vec<It>,
    pieces: Mutex<VecDeque<Vec<It>>>,
    log: PieceLog,
    /// The plane states D_ENDING: it answers core's end-with-reason (P_ENDING).
    ending: bool,
    /// Raised once the plane has been handed this many pieces (a money checkpoint that cuts the unit then).
    cut_on: Option<(usize, Arc<std::sync::atomic::AtomicBool>)>,
    /// The route declares no media session (row k1's gate closed); default: it declares [`CALL`].
    undeclared: bool,
    /// The usage classes the plane declares (none by default).
    classes: &'static [&'static str],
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

    fn usage_metadata(&self) -> crate::plane_driver::port_session::UsageMetadata {
        let classes: Vec<busbar_ports::plane::UsageClass> = self
            .classes
            .iter()
            .map(|class| busbar_ports::plane::UsageClass {
                class: (*class).into(),
                expected_units: None,
            })
            .collect();
        (0, classes.into())
    }

    fn ending(&self) -> bool {
        self.ending
    }

    // Row k1's session gate: every route of this plane declares the call shape ([`CALL`]), so a RENDEZVOUS
    // its request states is driven; a plane that states none is untouched by it.
    fn route_media(&self, _: u32) -> MediaRule {
        if self.undeclared {
            return MediaRule::Closed;
        }
        MediaRule::Declared(CALL)
    }

    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<Live, PortError> {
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
        self.log
            .lock()
            .unwrap()
            .push((from, exchange, flags, bytes.to_vec()));
        if let Some((at, cut)) = &self.cut_on {
            if self.log.lock().unwrap().len() == *at {
                cut.store(true, Ordering::SeqCst);
            }
        }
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

    fn end(&self, _: Live, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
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

    fn probe(&self, _: &TargetIn<'_>, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<Live, PortError> {
        Err(nope())
    }

    fn upstream(
        &self,
        _: &mut Live,
        _: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        if self.upstream.is_empty() {
            return Err(nope());
        }
        play(&self.upstream, sink);
        Ok(())
    }
}

struct Quiet;

impl Effects for Quiet {
    fn emit(&self, _: u64, _: &[u8]) {}
}

struct NoBooks;

impl Books for NoBooks {
    fn ended(&self, _: Ending, _: &SessionUsage) {}
    fn audit(&self, _: &AuditRow) {}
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

/// Channels whose attachments the test feeds: `preload` is queued on every attach; what the session writes is read
/// back from `writes`; `refuse_writes` closes the writer so a send fails.
#[derive(Default)]
struct FakeChannels {
    budget: Option<crate::channels::budget::InstanceBudget>,
    preload: Mutex<Vec<ChannelMsg>>,
    refuse_writes: bool,
    writes: Mutex<Vec<mpsc::Receiver<crate::channels::protected::GuardedWrite>>>,
    senders: Mutex<Vec<mpsc::Sender<ChannelMsg>>>,
    upstreams: Mutex<Vec<String>>,
    attached: AtomicUsize,
}

impl UpstreamChannels for FakeChannels {
    fn attach<'a>(
        &'a self,
        _: &'a Caller<'_>,
        upstream: &'a UpstreamDef,
        req: ChannelReq<'a>,
    ) -> BoxFut<'a, Result<Attachment, RecordsDenied>> {
        Box::pin(async move {
            self.attached.fetch_add(1, Ordering::SeqCst);
            self.upstreams
                .lock()
                .unwrap()
                .push(upstream.name.to_string());
            let (link, queue) = Link::new(
                false,
                crate::channels::frame::Framing::Ndjson,
                self.budget.as_ref().unwrap().link(),
            );
            let (tx, rx) = mpsc::channel(8);
            for message in self.preload.lock().unwrap().drain(..) {
                tx.try_send(message).ok().unwrap();
            }
            if !self.refuse_writes {
                self.writes.lock().unwrap().push(queue);
            }
            self.senders.lock().unwrap().push(tx);
            Attachment::linked(
                link,
                req.budget.clone(),
                1,
                u64::from(req.exchange),
                true,
                bytes::Bytes::new(),
                rx,
            )
        })
    }
}

struct Rig {
    budget: crate::channels::budget::InstanceBudget,
    channels: Arc<FakeChannels>,
    registry: Arc<SignalRegistry>,
    carrier: PortCarrier,
}

fn rig(mut channels: FakeChannels, upstreams: &[&str]) -> Rig {
    let budget = crate::channels::budget::ChannelBudget::new().instance();
    channels.budget = Some(budget.clone());
    let channels = Arc::new(channels);
    let registry = SignalRegistry::new();
    let carrier = PortCarrier::new(
        Arc::clone(&channels) as Arc<dyn UpstreamChannels>,
        table(upstreams),
        Arc::clone(&registry),
        Namespace {
            plugin: "plane-x".into(),
            name: "x".into(),
            instance: INSTANCE,
            slot: 0,
        },
        Arc::new(|| 0),
    );
    Rig {
        budget,
        channels,
        registry,
        carrier,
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

/// Runs `plane` as one session on this thread, the carrier aimed at upstream `member`.
fn run(rig: &Rig, plane: &Plane, point: Option<&str>) -> Result<Ran, SessionError> {
    finish(run_async(rig, plane, point))
}

async fn run_async(rig: &Rig, plane: &Plane, point: Option<&str>) -> Result<Ran, SessionError> {
    let session = rig.carrier.session_with_budget(Some(rig.budget.unit()));
    if let Some(member) = point {
        session.map.point(member);
    }
    let store = Store;
    let resolver = Resolver::new(&store, Some([1; 32])).with_channels(&session.host);
    let refusals = CoreRefusals::new();
    let drive: Drive<'_> = Drive {
        resolver: &resolver,
        members: None,
        send: None,
        protocol: "x",
        refusals: &refusals,
        effects: &Quiet,
        books: &NoBooks,
        carrier: Some(&session),
    };
    Box::pin(run_session(plane, &req(), b"{}", drive)).await
}

fn plane(request: Vec<It>, pieces: Vec<Vec<It>>) -> Plane {
    Plane {
        request,
        upstream: Vec::new(),
        pieces: Mutex::new(VecDeque::from(pieces)),
        log: Mutex::new(Vec::new()),
        ending: false,
        cut_on: None,
        undeclared: false,
        classes: &[],
    }
}

fn statuses(client: &[ToClient]) -> Vec<String> {
    client
        .iter()
        .map(|item| match item {
            ToClient::Head { status, .. } => format!("head {status}"),
            ToClient::Body(bytes) => format!("body {}", String::from_utf8_lossy(bytes)),
            ToClient::End => "end".to_owned(),
            _ => "other".to_owned(),
        })
        .collect()
}

#[test]
fn a_channel_message_reaches_the_plane_as_a_from_upstream_piece_and_its_write_reaches_the_channel()
{
    let rig = rig(
        FakeChannels {
            preload: Mutex::new(vec![ChannelMsg::Message(b"world".to_vec().into())]),
            ..FakeChannels::default()
        },
        &["member"],
    );
    let plane = plane(
        vec![It::Channel],
        vec![
            // piece 1: the CH_ATTACH; the plane's first message on the channel, a call that expects a reply.
            vec![It::ExMsg(1, MSG_ASK, b"hello")],
            // piece 2: the reply the channel delivered.
            vec![
                It::Respond(200),
                It::Body(b"got world"),
                It::End,
                It::Finish,
            ],
        ],
    );
    let ran = run(&rig, &plane, Some("member")).unwrap();
    let log = plane.log.lock().unwrap().clone();
    assert_eq!(log.len(), 2);
    assert_eq!((log[0].0, log[0].1, log[0].2), (FROM_CORE, 1, P_CHANNEL));
    assert_eq!(
        log[1],
        (FROM_UPSTREAM, 1, P_TEXT | P_FIN, b"world".to_vec()),
        "the message of exchange 1's channel, delivered to the plane"
    );
    assert_eq!(statuses(&ran.client), ["head 200", "body got world", "end"]);
    assert!(ran.finished);
    assert_eq!(
        rig.channels.upstreams.lock().unwrap().clone(),
        ["member"],
        "the CHANNEL attached the current target's upstream"
    );
    let written = rig.channels.writes.lock().unwrap()[0].try_recv().unwrap();
    assert_eq!(
        written.as_bytes(),
        b"hello",
        "the EX_MSG was written to the channel"
    );
}

/// OUTPUT-GATE-COVERAGE (pm/OUTPUT-GATE-DESIGN.md sections 3, 4, fail closed): on a unit whose selection holds an
/// output gate, what the plane hands the client for a channel's delivery (the carrier's pump) is content like an
/// upstream's: it reaches the client only through its output gates. One the plane stated no OUTPUT for is
/// refused, never handed on, and the held session ends with the refusal.
#[test]
fn gated_unit_carrier_delivery_without_output_never_reaches_the_client() {
    let rig = rig(
        FakeChannels {
            preload: Mutex::new(vec![ChannelMsg::Message(b"world".to_vec().into())]),
            ..FakeChannels::default()
        },
        &["member"],
    );
    let plane = plane(
        vec![It::Channel],
        vec![
            vec![It::ExMsg(1, MSG_ASK, b"hello")],
            // The answer to the channel's delivery: content with no OUTPUT stated.
            vec![
                It::Respond(200),
                It::Body(b"got world"),
                It::End,
                It::Finish,
            ],
        ],
    );
    let gate = crate::plane_driver::port_upstream::tests::Gated::new(
        None,
        crate::config::DEFAULT_OUTPUT_WINDOW_BYTES,
    );
    let session = rig.carrier.session_with_budget(Some(rig.budget.unit()));
    session.map.point("member");
    let store = Store;
    let resolver = Resolver::new(&store, Some([1; 32])).with_channels(&session.host);
    let refusals = CoreRefusals::new();
    let drive: Drive<'_> = Drive {
        resolver: &resolver,
        members: None,
        send: None,
        protocol: "x",
        refusals: &refusals,
        effects: &gate,
        books: &NoBooks,
        carrier: Some(&session),
    };
    let result = finish(run_session(&plane, &req(), b"{}", drive));
    assert_eq!(
        plane.log.lock().unwrap().len(),
        2,
        "the channel's message was delivered to the plane"
    );
    assert_eq!(
        gate.screened(),
        [None],
        "the delivery's content went to the gate, with no document stated"
    );
    let delivered = result.as_ref().ok().map(|ran| statuses(&ran.client));
    assert!(
        matches!(result, Err(SessionError::HookRefused(_))),
        "the refused delivery ends the session with the refusal; client got {delivered:?}"
    );
}

#[test]
fn a_channel_with_no_target_upstream_is_a_p_error_and_the_session_ends() {
    let rig = rig(FakeChannels::default(), &["member"]);
    let plane = plane(
        vec![It::Channel],
        vec![vec![It::Respond(502), It::End, It::Finish]],
    );
    let ran = run(&rig, &plane, None).unwrap();
    let log = plane.log.lock().unwrap().clone();
    assert_eq!((log[0].0, log[0].1, log[0].2), (FROM_CORE, 1, P_ERROR));
    assert_eq!(rig.channels.attached.load(Ordering::SeqCst), 0);
    assert!(ran.finished);
}

#[test]
fn a_channel_that_ends_is_a_p_error_on_its_exchange_and_the_channel_is_let_go() {
    let rig = rig(
        FakeChannels {
            preload: Mutex::new(vec![ChannelMsg::Ended]),
            ..FakeChannels::default()
        },
        &["member"],
    );
    let plane = plane(
        vec![It::Channel],
        vec![vec![], vec![It::Respond(502), It::End, It::Finish]],
    );
    let ran = run(&rig, &plane, Some("member")).unwrap();
    let log = plane.log.lock().unwrap().clone();
    assert_eq!((log[0].0, log[0].1, log[0].2), (FROM_CORE, 1, P_CHANNEL));
    assert_eq!((log[1].0, log[1].1, log[1].2), (FROM_CORE, 1, P_ERROR));
    assert!(ran.finished);
}

#[test]
fn a_write_the_channel_refuses_ends_it_with_a_p_error_for_the_plane() {
    let rig = rig(
        FakeChannels {
            refuse_writes: true,
            ..FakeChannels::default()
        },
        &["member"],
    );
    let plane = plane(
        vec![It::Channel],
        vec![
            vec![It::ExMsg(1, 0, b"x")],
            vec![It::Respond(502), It::End, It::Finish],
        ],
    );
    let ran = run(&rig, &plane, Some("member")).unwrap();
    let log = plane.log.lock().unwrap().clone();
    assert_eq!((log[1].0, log[1].1, log[1].2), (FROM_CORE, 1, P_ERROR));
    assert!(ran.finished);
}

#[test]
fn an_ex_msg_on_an_exchange_that_holds_nothing_is_dropped_and_the_session_ends_with_its_answer() {
    let rig = rig(FakeChannels::default(), &["member"]);
    // An EX_MSG is an upstream exchange item: it is placed in a piece answer (here the CH_ATTACH's), never in the
    // request answer, where it is out of place.
    let plane = plane(
        vec![It::Channel],
        vec![vec![
            It::Respond(200),
            It::ExMsg(5, 0, b"x"),
            It::End,
            It::Finish,
        ]],
    );
    let started = Instant::now();
    let ran = run(&rig, &plane, Some("member")).unwrap();
    let log = plane.log.lock().unwrap().clone();
    assert_eq!(
        (log.len(), log[0].0, log[0].1, log[0].2),
        (1, FROM_CORE, 1, P_CHANNEL),
        "the dropped message sends the plane nothing more than its attach"
    );
    assert!(
        started.elapsed() < Duration::from_secs(1),
        "nothing is held: no wait"
    );
    assert_eq!(statuses(&ran.client), ["head 200", "end"]);
}

#[tokio::test(start_paused = true)]
async fn a_wake_time_delivers_p_timer_when_it_passes() {
    let rig = rig(FakeChannels::default(), &[]);
    let plane = plane(
        vec![It::WakeAt(30_000_000)],
        vec![vec![It::Respond(200), It::End, It::Finish]],
    );
    let mut running = Box::pin(run_async(&rig, &plane, None));
    assert!(futures::poll!(running.as_mut()).is_pending());
    assert!(plane.log.lock().unwrap().is_empty());

    tokio::time::advance(Duration::from_millis(29)).await;
    assert!(futures::poll!(running.as_mut()).is_pending());
    assert!(plane.log.lock().unwrap().is_empty());

    let ran = tokio::time::timeout(Duration::from_millis(2), running)
        .await
        .expect("wake time passed")
        .unwrap();
    let log = plane.log.lock().unwrap().clone();
    assert_eq!(log, [(FROM_CORE, 0, P_TIMER, Vec::new())]);
    assert!(ran.finished);
    assert_eq!(ran.wake_at, None);
}

#[test]
fn a_detached_session_is_delivered_the_signals_of_its_key_until_finish() {
    let rig = rig(FakeChannels::default(), &[]);
    let plane = plane(
        vec![It::Detach(30)],
        vec![vec![
            It::Respond(200),
            It::Body(b"signalled"),
            It::End,
            It::Finish,
        ]],
    );
    let registry = Arc::clone(&rig.registry);
    let sender = std::thread::spawn(move || {
        let waited = Instant::now();
        while registry.live(INSTANCE, b"k") == 0 {
            assert!(
                waited.elapsed() < Duration::from_secs(5),
                "the session registered"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        crate::channels::SessionSignals::signal(&*registry, INSTANCE, b"k", None, P_SIGNAL, b"k")
    });
    let ran = run(&rig, &plane, None).unwrap();
    assert_eq!(sender.join().unwrap(), 1);
    let log = plane.log.lock().unwrap().clone();
    assert_eq!(log, [(FROM_CORE, 0, P_SIGNAL, b"k".to_vec())]);
    assert!(ran.finished);
    assert_eq!(
        rig.registry.live(INSTANCE, b"k"),
        0,
        "the registration ends with the session"
    );
}

/// Waits (at most 5 s) until `registry` holds a session under `key`, then signals it with the key as its bytes.
/// `None`: no session ever registered under it.
fn signal_when_registered(registry: &SignalRegistry, key: &'static [u8]) -> Option<u32> {
    let waited = Instant::now();
    while registry.live(INSTANCE, key) == 0 {
        if waited.elapsed() > Duration::from_secs(5) {
            return None;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    Some(crate::channels::SessionSignals::signal(
        registry, INSTANCE, key, None, P_SIGNAL, key,
    ))
}

#[test]
fn a_detached_session_is_registered_under_every_key_its_answer_named() {
    let rig = rig(FakeChannels::default(), &[]);
    let plane = plane(
        vec![It::DetachKey(10, b"a"), It::DetachKey(10, b"b")],
        vec![vec![], vec![It::Respond(200), It::End, It::Finish]],
    );
    let registry = Arc::clone(&rig.registry);
    let sender = std::thread::spawn(move || {
        [
            signal_when_registered(&registry, b"a"),
            signal_when_registered(&registry, b"b"),
        ]
    });
    let ran = run(&rig, &plane, None).unwrap();
    assert_eq!(
        sender.join().unwrap(),
        [Some(1), Some(1)],
        "the session registered under both keys"
    );
    let log = plane.log.lock().unwrap().clone();
    assert_eq!(
        log,
        [
            (FROM_CORE, 0, P_SIGNAL, b"a".to_vec()),
            (FROM_CORE, 0, P_SIGNAL, b"b".to_vec())
        ]
    );
    assert!(ran.finished);
    assert_eq!(
        (
            rig.registry.live(INSTANCE, b"a"),
            rig.registry.live(INSTANCE, b"b")
        ),
        (0, 0),
        "every registration ends with the session"
    );
}

#[test]
fn a_detach_in_a_later_answer_adds_its_key_to_the_held_session() {
    let rig = rig(FakeChannels::default(), &[]);
    let plane = plane(
        vec![It::DetachKey(10, b"a")],
        vec![
            vec![It::DetachKey(10, b"b")],
            vec![It::Respond(200), It::End, It::Finish],
        ],
    );
    let registry = Arc::clone(&rig.registry);
    let sender = std::thread::spawn(move || {
        [
            signal_when_registered(&registry, b"a"),
            signal_when_registered(&registry, b"b"),
        ]
    });
    let ran = run(&rig, &plane, None).unwrap();
    assert_eq!(
        sender.join().unwrap(),
        [Some(1), Some(1)],
        "the later DETACH's key was registered too"
    );
    let log = plane.log.lock().unwrap().clone();
    assert_eq!(
        log,
        [
            (FROM_CORE, 0, P_SIGNAL, b"a".to_vec()),
            (FROM_CORE, 0, P_SIGNAL, b"b".to_vec())
        ]
    );
    assert!(ran.finished);
}

#[test]
fn a_detach_whose_ttl_passed_ends_the_session_without_waiting_for_a_signal() {
    let rig = rig(FakeChannels::default(), &[]);
    let plane = plane(vec![It::Detach(0), It::Respond(200), It::End], vec![]);
    let started = Instant::now();
    let ran = run(&rig, &plane, None).unwrap();
    assert!(started.elapsed() < Duration::from_secs(2));
    assert!(!ran.finished);
    assert_eq!(statuses(&ran.client), ["head 200", "end"]);
}

/// SESSION-BUDGET-CUT-S1-S1-S1: a held session is still bounded when it may finish. At its bound (its
/// DETACH ttl) core ends it, and a plane that states D_ENDING is first handed `piece(FROM_CORE, 0,
/// P_ENDING, EndingRec { reason: END_DEADLINE })`, once.
#[test]
fn a_held_session_at_its_bound_hands_its_plane_the_deadline_before_it_ends() {
    let rig = rig(FakeChannels::default(), &[]);
    let mut plane = plane(vec![It::Detach(0), It::Respond(200), It::End], vec![vec![]]);
    plane.ending = true;
    let ran = run(&rig, &plane, None).unwrap();
    assert!(!ran.finished);
    let mut reason = vec![0u8; 16];
    reason[..4].copy_from_slice(&busbar_plugin_sdk::plane::END_DEADLINE.to_le_bytes());
    let log = plane.log.lock().unwrap().clone();
    assert_eq!(
        log,
        [(FROM_CORE, 0, busbar_plugin_sdk::plane::P_ENDING, reason)],
        "the plane is told why core ends the session, once"
    );
    assert_eq!(statuses(&ran.client), ["head 200", "end"]);
}

/// A held session at its bound on a plane without D_ENDING ends as before: nothing is sent to its plane.
#[test]
fn a_held_session_at_its_bound_on_a_plane_without_d_ending_is_sent_nothing() {
    let rig = rig(FakeChannels::default(), &[]);
    let plane = plane(vec![It::Detach(0), It::Respond(200), It::End], vec![]);
    let ran = run(&rig, &plane, None).unwrap();
    assert!(!ran.finished);
    assert!(plane.log.lock().unwrap().is_empty());
    assert_eq!(statuses(&ran.client), ["head 200", "end"]);
}

fn ending_bytes(reason: u32) -> Vec<u8> {
    let mut bytes = vec![0; std::mem::size_of::<busbar_plugin_sdk::plane::EndingRec>()];
    bytes[..4].copy_from_slice(&reason.to_le_bytes());
    bytes
}

/// A carrier gate and client sink: decisions and bytes actually handed out, separately recorded.
#[derive(Default)]
struct Gated {
    timeout: bool,
    cut_after_windows: Option<usize>,
    screened: Mutex<Vec<Option<Vec<u8>>>>,
    written: Mutex<Vec<ToClient>>,
}

impl crate::plane_driver::port_session::ClientSink for Gated {
    fn poll_items(
        &self,
        _: &mut std::task::Context<'_>,
        items: &mut Vec<ToClient>,
    ) -> std::task::Poll<bool> {
        self.written.lock().unwrap().append(items);
        std::task::Poll::Ready(true)
    }
}

impl Effects for Gated {
    fn emit(&self, _: u64, _: &[u8]) {}

    fn client(&self) -> Option<&dyn crate::plane_driver::port_session::ClientSink> {
        Some(self)
    }

    fn screens_output(&self) -> bool {
        true
    }

    fn budget_cut(&self) -> bool {
        self.cut_after_windows
            .is_some_and(|count| self.screened.lock().unwrap().len() >= count)
    }

    fn screen_output<'s>(
        &'s self,
        output: Option<(Arc<str>, busbar_contract::secure::SecureVec)>,
    ) -> BoxFut<'s, Result<(), SessionError>> {
        let document = output.map(|(_, bytes)| bytes.as_slice().to_vec());
        let reject = self.timeout
            || document
                .as_deref()
                .is_none_or(|bytes| bytes.windows(3).any(|word| word == b"bad"));
        self.screened.lock().unwrap().push(document);
        Box::pin(std::future::ready(if reject {
            Err(SessionError::CoreRefused(
                busbar_plugin_sdk::fail::refused::R_POLICY,
            ))
        } else {
            Ok(())
        }))
    }
}

/// Drive the pump with its task still available: a policy block must release the held channels
/// before returning, rather than relying on the eventual drop of the whole task.
fn gated_pump(rig: &Rig, plane: &Plane, effects: &Gated) -> Result<(), SessionError> {
    use crate::plane_driver::port_session::Task;
    let session = rig.carrier.session_with_budget(Some(rig.budget.unit()));
    session.map.point("member");
    let store = Store;
    let resolver = Resolver::new(&store, Some([1; 32])).with_channels(&session.host);
    finish(async {
        let (mut task, first) = Task::begin(plane, &req(), b"{}", effects).unwrap();
        let mut ran = Ran::default();
        super::CarrierSession::apply(&mut task, first, &mut ran, &resolver, effects, &NoBooks)
            .await
            .unwrap();
        let result = session
            .pump(&mut task, &mut ran, &resolver, effects, &NoBooks)
            .await;
        assert_eq!(
            task.held.len(),
            0,
            "the live task releases all media and channels"
        );
        assert!(
            task.ending(busbar_plugin_sdk::plane::END_POLICY_BLOCKED, effects)
                .is_none(),
            "the end reason is delivered at most once"
        );
        result
    })
}

#[test]
fn a_carrier_policy_block_drops_the_delivery_releases_channels_and_screens_its_last_items() {
    let rig = rig(
        FakeChannels {
            preload: Mutex::new(vec![
                ChannelMsg::Message(b"first".to_vec().into()),
                ChannelMsg::Message(b"later".to_vec().into()),
            ]),
            ..FakeChannels::default()
        },
        &["member"],
    );
    let mut plane = plane(
        vec![It::Channel],
        vec![
            vec![],
            vec![It::Body(b"bad tool call"), It::Output(b"bad tool call")],
            vec![It::Body(b"session ended"), It::Output(b"session ended")],
        ],
    );
    plane.ending = true;
    let effects = Gated::default();
    assert!(matches!(
        gated_pump(&rig, &plane, &effects),
        Err(SessionError::CoreRefused(
            busbar_plugin_sdk::fail::refused::R_POLICY
        ))
    ));
    assert_eq!(
        statuses(&effects.written.lock().unwrap()),
        ["body session ended"]
    );
    assert_eq!(
        *effects.screened.lock().unwrap(),
        [
            Some(b"bad tool call".to_vec()),
            Some(b"session ended".to_vec())
        ]
    );
    let log = plane.log.lock().unwrap();
    assert_eq!(
        log.len(),
        3,
        "attach, first delivery, ending; no later delivery"
    );
    assert_eq!(
        log[2],
        (
            FROM_CORE,
            0,
            busbar_plugin_sdk::plane::P_ENDING,
            ending_bytes(busbar_plugin_sdk::plane::END_POLICY_BLOCKED)
        )
    );
}

#[test]
fn a_carrier_gate_timeout_drops_even_the_last_items_and_ends_policy_blocked() {
    let rig = rig(
        FakeChannels {
            preload: Mutex::new(vec![ChannelMsg::Message(b"first".to_vec().into())]),
            ..FakeChannels::default()
        },
        &["member"],
    );
    let mut plane = plane(
        vec![It::Channel],
        vec![
            vec![],
            vec![It::Body(b"safe"), It::Output(b"safe")],
            vec![It::Body(b"session ended"), It::Output(b"session ended")],
        ],
    );
    plane.ending = true;
    let effects = Gated {
        timeout: true,
        ..Gated::default()
    };
    assert!(matches!(
        gated_pump(&rig, &plane, &effects),
        Err(SessionError::CoreRefused(
            busbar_plugin_sdk::fail::refused::R_POLICY
        ))
    ));
    assert_eq!(effects.written.lock().unwrap().len(), 0);
    assert_eq!(effects.screened.lock().unwrap().len(), 2);
    let log = plane.log.lock().unwrap();
    assert_eq!(log.len(), 3);
    assert_eq!(log[2].2, busbar_plugin_sdk::plane::P_ENDING);
    assert_eq!(
        log[2].3,
        ending_bytes(busbar_plugin_sdk::plane::END_POLICY_BLOCKED)
    );
}

#[test]
fn a_carrier_deadline_screens_and_drops_rejected_last_items() {
    let rig = rig(FakeChannels::default(), &[]);
    let mut plane = plane(
        vec![It::Detach(0)],
        vec![vec![It::Body(b"bad ending"), It::Output(b"bad ending")]],
    );
    plane.ending = true;
    let effects = Gated::default();
    gated_pump(&rig, &plane, &effects).unwrap();
    assert_eq!(effects.written.lock().unwrap().len(), 0);
    assert_eq!(
        *effects.screened.lock().unwrap(),
        [Some(b"bad ending".to_vec())]
    );
    let log = plane.log.lock().unwrap();
    assert_eq!(
        *log,
        [(
            FROM_CORE,
            0,
            busbar_plugin_sdk::plane::P_ENDING,
            ending_bytes(busbar_plugin_sdk::plane::END_DEADLINE)
        )]
    );
}

#[test]
fn a_carrier_budget_cut_screens_and_drops_rejected_last_items() {
    let rig = rig(FakeChannels::default(), &[]);
    let mut plane = plane(
        vec![It::WakeAt(0)],
        vec![
            vec![It::Body(b"safe"), It::Output(b"safe")],
            vec![It::Body(b"bad ending"), It::Output(b"bad ending")],
        ],
    );
    plane.ending = true;
    let effects = Gated {
        cut_after_windows: Some(1),
        ..Gated::default()
    };
    assert!(matches!(
        gated_pump(&rig, &plane, &effects),
        Err(SessionError::CoreRefused(
            busbar_plugin_sdk::fail::refused::R_BUDGET
        ))
    ));
    assert_eq!(statuses(&effects.written.lock().unwrap()), ["body safe"]);
    assert_eq!(
        *effects.screened.lock().unwrap(),
        [Some(b"safe".to_vec()), Some(b"safebad ending".to_vec())]
    );
    let log = plane.log.lock().unwrap();
    assert_eq!(log.len(), 2);
    assert_eq!(
        log[1],
        (
            FROM_CORE,
            0,
            busbar_plugin_sdk::plane::P_ENDING,
            ending_bytes(busbar_plugin_sdk::plane::END_BUDGET_EXHAUSTED)
        )
    );
}

#[test]
fn an_already_exhausted_held_session_ends_before_its_next_delivery() {
    let rig = rig(
        FakeChannels {
            preload: Mutex::new(vec![ChannelMsg::Message(b"later".to_vec().into())]),
            ..FakeChannels::default()
        },
        &["member"],
    );
    let mut plane = plane(
        vec![It::Channel],
        vec![vec![], vec![It::Body(b"ending"), It::Output(b"ending")]],
    );
    plane.ending = true;
    let effects = Gated {
        cut_after_windows: Some(0),
        ..Gated::default()
    };
    assert!(matches!(
        gated_pump(&rig, &plane, &effects),
        Err(SessionError::CoreRefused(
            busbar_plugin_sdk::fail::refused::R_BUDGET
        ))
    ));
    let log = plane.log.lock().unwrap();
    assert_eq!(log.len(), 2, "attach and ending only: {log:?}");
    assert_eq!(
        log[1],
        (
            FROM_CORE,
            0,
            busbar_plugin_sdk::plane::P_ENDING,
            ending_bytes(busbar_plugin_sdk::plane::END_BUDGET_EXHAUSTED)
        )
    );
    assert_eq!(statuses(&effects.written.lock().unwrap()), ["body ending"]);
}

// ---- a held session sends the exchanges its plane opens (Follow) ------------------------------------------------

/// The walk's carrier for [`a_held_reply_stays_open_while_a_further_exchange_is_sent_and_answered`]: exchange 0
/// is refused 405 (the member answers on a held stream instead), every further exchange is taken 202, and each
/// one sent is recorded with whether the held channel was still attached when it went out.
struct HeldFar {
    sent: Vec<(u32, String, Vec<u8>, usize)>,
    channels: Arc<FakeChannels>,
}

impl crate::plane_driver::port_upstream::UpSend for HeldFar {
    type Rest<'a> = crate::plane_driver::port_upstream::Whole;

    async fn open<'a>(
        &'a mut self,
        _: &'a Candidate,
        _: crate::plane_driver::port_session::UpExchange,
    ) -> Result<
        crate::plane_driver::port_upstream::UpOpen<Self::Rest<'a>>,
        crate::plane_driver::port_upstream::SendFailed,
    > {
        Ok(crate::plane_driver::port_upstream::UpReply {
            status: 405,
            headers: Vec::new(),
            body: Vec::new(),
        }
        .opened())
    }

    async fn follow<'a>(
        &'a mut self,
        _: &'a Candidate,
        exchange: crate::plane_driver::port_session::UpExchange,
    ) -> Result<
        crate::plane_driver::port_upstream::UpOpen<Self::Rest<'a>>,
        crate::plane_driver::port_upstream::SendFailed,
    > {
        let open = self
            .channels
            .senders
            .lock()
            .unwrap()
            .iter()
            .filter(|tx| !tx.is_closed())
            .count();
        self.sent.push((
            exchange.id,
            exchange.path.as_deref().unwrap_or_default().to_owned(),
            exchange.body.clone(),
            open,
        ));
        Ok(crate::plane_driver::port_upstream::UpReply {
            status: 202,
            headers: Vec::new(),
            body: Vec::new(),
        }
        .opened())
    }
}

/// The 2024-11-05 shape, kind-generic: the member refuses exchange 0, the plane holds a CARRIER channel on it,
/// the channel's first message names where requests go, and the plane sends one there as a further exchange
/// (UP_NEW 2) while the channel stays open. Core sends it to the member the walk served, delivers its reply as
/// `piece(FROM_UPSTREAM, 2, P_HEAD)` then `P_END`, and the answer the channel carries next reaches the plane on
/// exchange 1: the further exchange went out and was answered while the held reply was still open.
#[test]
fn a_held_reply_stays_open_while_a_further_exchange_is_sent_and_answered() {
    let rig = rig(
        FakeChannels {
            preload: Mutex::new(vec![
                ChannelMsg::Message(b"event: endpoint\ndata: /messages".to_vec().into()),
                ChannelMsg::Message(b"answer".to_vec().into()),
            ]),
            ..FakeChannels::default()
        },
        &["member"],
    );
    let mut plane = plane(
        vec![It::Forward],
        vec![
            // 1: exchange 0's head (405): hold a channel on the member.
            vec![It::Channel],
            // 2: the CH_ATTACH.
            vec![],
            // 3: exchange 0's end.
            vec![],
            // 4: the channel's endpoint: one request to it, as exchange 2.
            vec![
                It::UpNew(2),
                It::UpMethod("POST"),
                It::UpPath("/messages"),
                It::UpBody(b"request"),
                It::UpEnd,
            ],
            // 5, 6: exchange 2's head (202) and end.
            vec![],
            vec![],
            // 7: the answer on the channel.
            vec![It::Respond(200), It::Body(b"answered"), It::End, It::Finish],
        ],
    );
    plane.upstream = vec![
        It::UpMethod("POST"),
        It::UpPath("/sse"),
        It::UpBody(b"{}"),
        It::UpEnd,
    ];
    let session = rig.carrier.session_with_budget(Some(rig.budget.unit()));
    let store = Store;
    let resolver = Resolver::new(&store, Some([1; 32])).with_channels(&session.host);
    let refusals = CoreRefusals::new();
    let mut picks = Picks {
        queue: VecDeque::from([candidate("member")]),
        said: Vec::new(),
    };
    let mut far = HeldFar {
        sent: Vec::new(),
        channels: Arc::clone(&rig.channels),
    };
    let drive = Drive {
        resolver: &resolver,
        members: Some(&mut picks),
        send: Some(&mut far),
        protocol: "x",
        refusals: &refusals,
        effects: &Quiet,
        books: &NoBooks,
        carrier: Some(&session),
    };
    let ran = finish(run_session(&plane, &req(), b"{}", drive)).unwrap();
    assert_eq!(
        far.sent,
        [(2, "/messages".to_owned(), b"request".to_vec(), 1)],
        "the further exchange went to the served member while the held channel was attached"
    );
    let log: Vec<(u32, u32, u32)> = plane
        .log
        .lock()
        .unwrap()
        .iter()
        .map(|(from, exchange, flags, _)| (*from, *exchange, *flags))
        .collect();
    let at = |entry: (u32, u32, u32)| log.iter().position(|e| *e == entry);
    let head = at((FROM_UPSTREAM, 2, busbar_plugin_sdk::plane::P_HEAD)).expect("exchange 2's head");
    let end = at((FROM_UPSTREAM, 2, busbar_plugin_sdk::plane::P_END)).expect("exchange 2's end");
    let answers: Vec<usize> = log
        .iter()
        .enumerate()
        .filter(|(_, e)| **e == (FROM_UPSTREAM, 1, P_TEXT | P_FIN))
        .map(|(i, _)| i)
        .collect();
    assert_eq!(
        answers.len(),
        2,
        "both channel messages were delivered: {log:?}"
    );
    assert!(
        answers[0] < head && head < end && end < answers[1],
        "endpoint, then exchange 2's reply, then the answer the held channel carried: {log:?}"
    );
    assert_eq!(statuses(&ran.client), ["head 200", "body answered", "end"]);
    assert_eq!(rig.channels.attached.load(Ordering::SeqCst), 1);
}

/// Effects that count every far-end dial of the session (`Effects::dialled`, where the unit is booked as run)
/// and report the unit cut once `cut` is raised (`Effects::budget_cut`, a money checkpoint's `Cut`).
#[derive(Default)]
struct Metered {
    dials: AtomicUsize,
    cut: Arc<std::sync::atomic::AtomicBool>,
}

impl Effects for Metered {
    fn emit(&self, _: u64, _: &[u8]) {}
    fn dialled(&self) {
        self.dials.fetch_add(1, Ordering::SeqCst);
    }
    fn budget_cut(&self) -> bool {
        self.cut.load(Ordering::SeqCst)
    }
}

type SentExchange = (u32, String, Vec<u8>, usize);

/// The held-reply session of [`a_held_reply_stays_open_while_a_further_exchange_is_sent_and_answered`] under
/// `effects`, its plane cutting the unit (`effects.cut`) once handed `cut_at` pieces: what it came to, and the
/// further exchanges the walk's carrier was asked to send.
fn held_session(
    effects: &Metered,
    cut_at: Option<usize>,
) -> (Result<Ran, SessionError>, Vec<SentExchange>) {
    let (ran, sent, _) = held_session_opening(effects, cut_at, &[2]);
    (ran, sent)
}

/// Every piece a plane was handed, in order.
type Handed = Vec<(u32, u32, u32, Vec<u8>)>;

/// [`held_session`], the channel's endpoint opening one further exchange per id in `opens` (each then answered by
/// its head and end pieces, in order): also every piece its plane was handed.
fn held_session_opening(
    effects: &Metered,
    cut_at: Option<usize>,
    opens: &[u32],
) -> (Result<Ran, SessionError>, Vec<SentExchange>, Handed) {
    held_session_booked(effects, cut_at, opens, &NoBooks)
}

/// [`held_session_opening`], the unit booked on `books`.
fn held_session_booked(
    effects: &Metered,
    cut_at: Option<usize>,
    opens: &[u32],
    books: &dyn Books,
) -> (Result<Ran, SessionError>, Vec<SentExchange>, Handed) {
    let rig = rig(
        FakeChannels {
            preload: Mutex::new(vec![
                ChannelMsg::Message(b"event: endpoint\ndata: /messages".to_vec().into()),
                ChannelMsg::Message(b"answer".to_vec().into()),
            ]),
            ..FakeChannels::default()
        },
        &["member"],
    );
    let endpoint: Vec<It> = opens
        .iter()
        .flat_map(|&id| {
            [
                It::UpNew(id),
                It::UpMethod("POST"),
                It::UpPath("/messages"),
                It::UpBody(b"request"),
                It::UpEnd,
            ]
        })
        .collect();
    let mut pieces = vec![vec![It::Channel], vec![], vec![], endpoint];
    // Each further exchange's head and end.
    pieces.extend(opens.iter().flat_map(|_| [vec![], vec![]]));
    pieces.push(vec![
        It::Respond(200),
        It::Body(b"answered"),
        It::End,
        It::Finish,
    ]);
    let mut plane = plane(vec![It::Forward], pieces);
    plane.upstream = vec![
        It::UpMethod("POST"),
        It::UpPath("/sse"),
        It::UpBody(b"{}"),
        It::UpEnd,
    ];
    plane.cut_on = cut_at.map(|at| (at, Arc::clone(&effects.cut)));
    let session = rig.carrier.session_with_budget(Some(rig.budget.unit()));
    let store = Store;
    let resolver = Resolver::new(&store, Some([1; 32])).with_channels(&session.host);
    let refusals = CoreRefusals::new();
    let mut picks = Picks {
        queue: VecDeque::from([candidate("member")]),
        said: Vec::new(),
    };
    let mut far = HeldFar {
        sent: Vec::new(),
        channels: Arc::clone(&rig.channels),
    };
    let drive = Drive {
        resolver: &resolver,
        members: Some(&mut picks),
        send: Some(&mut far),
        protocol: "x",
        refusals: &refusals,
        effects,
        books,
        carrier: Some(&session),
    };
    let ran = finish(run_session(&plane, &req(), b"{}", drive));
    let handed = std::mem::take(&mut *plane.log.lock().unwrap());
    (ran, far.sent, handed)
}

/// SECURITY-MONEY: an exchange a held session sends is no free upstream call. It goes out through the walk's own
/// carrier (`UpSend::follow`, the far end's admission of a further exchange on the served member), and the unit is
/// told of it as of every dial (`Effects::dialled`): exchange 0 and the held session's exchange 2 are two dials, as
/// a walk with one further exchange is.
#[test]
fn an_exchange_a_held_session_sends_is_dialled_through_the_walks_carrier_like_a_further_exchange() {
    let effects = Metered::default();
    let (ran, sent) = held_session(&effects, None);
    let ran = ran.unwrap();
    assert_eq!(
        sent.len(),
        1,
        "one further exchange, through the walk's carrier"
    );
    assert_eq!(
        effects.dials.load(Ordering::SeqCst),
        2,
        "exchange 0 and the held session's exchange are both dials of the unit"
    );
    assert_eq!(statuses(&ran.client), ["head 200", "body answered", "end"]);
}

/// SECURITY-MONEY: a unit its money cut (a checkpoint answered `Cut`) sends nothing more from a held session: the
/// exchange its plane opens after the cut is never sent, and the session ends `R_BUDGET`, as a walk stops reading
/// (`within_budget`) once its unit is cut.
#[test]
fn a_held_session_whose_unit_was_cut_sends_no_further_exchange() {
    let effects = Metered::default();
    // The 4th piece is the channel's endpoint, whose answer opens exchange 2: the unit is cut as it is handed over.
    let (ran, sent) = held_session(&effects, Some(4));
    assert!(
        sent.is_empty(),
        "nothing is sent once the unit is cut: {sent:?}"
    );
    assert_eq!(effects.dials.load(Ordering::SeqCst), 1, "exchange 0 alone");
    assert!(
        matches!(
            ran,
            Err(SessionError::CoreRefused(
                busbar_plugin_sdk::fail::refused::R_BUDGET
            ))
        ),
        "the session ends on its cut: {:?}",
        ran.map(|r| statuses(&r.client))
    );
}

/// SECURITY-MONEY: a session core ended at its budget cut (`R_BUDGET`) is booked as core ended it, never as a
/// plane failure: a failed plane end gives back every fee leg (!3860), while the fee of a session core cut stays
/// charged as its plane reported it (e2e_live_dialects' budget cuts, e2e_realtime_ticket's dried hard budget).
#[test]
fn a_held_session_cut_at_its_budget_is_booked_core_ended_not_as_a_plane_failure() {
    let effects = Metered::default();
    let books = Endings::default();
    let (ran, _, _) = held_session_booked(&effects, Some(4), &[2], &books);
    assert!(
        matches!(
            ran,
            Err(SessionError::CoreRefused(
                busbar_plugin_sdk::fail::refused::R_BUDGET
            ))
        ),
        "the session ends on its cut: {:?}",
        ran.map(|r| statuses(&r.client))
    );
    let endings: Vec<String> = books
        .0
        .lock()
        .unwrap()
        .iter()
        .map(|ending| format!("{ending:?}"))
        .collect();
    assert_eq!(
        endings,
        ["CoreEnded"],
        "a budget cut is core's end of the unit, booked once"
    );
}

/// SECURITY-MONEY (R4): a cut the session's own effects report is the unit's cut, even under the walk's metering.
/// `run_session` wraps the session's effects in `port_serve::Metered`; a cut raised on those inner effects still
/// stops the held session. Through carry: the channel's endpoint opens exchanges 2 and 3, the unit is cut as
/// exchange 2's reply ends, exchange 3 is never sent, and the session ends `R_BUDGET`.
#[test]
fn a_cut_on_the_inner_effects_stops_the_next_exchange_carry_would_send() {
    let effects = Metered::default();
    // Pieces: 1 exchange 0's head, 2 CH_ATTACH, 3 exchange 0's end, 4 the endpoint (opens 2 and 3), 5 and 6
    // exchange 2's head and end: the unit is cut as exchange 2's end is handed over.
    let (ran, sent, handed) = held_session_opening(&effects, Some(6), &[2, 3]);
    let sent: Vec<u32> = sent.iter().map(|(id, ..)| *id).collect();
    assert_eq!(sent, [2], "exchange 3 is not sent once the unit is cut");
    assert_eq!(
        effects.dials.load(Ordering::SeqCst),
        2,
        "exchange 0 and exchange 2 only"
    );
    assert_eq!(
        handed.len(),
        6,
        "nothing more is handed to the plane after the cut: {handed:?}"
    );
    assert!(
        matches!(
            ran,
            Err(SessionError::CoreRefused(
                busbar_plugin_sdk::fail::refused::R_BUDGET
            ))
        ),
        "the session ends on its cut: {:?}",
        ran.map(|r| statuses(&r.client))
    );
}

/// SECURITY-MONEY (R4): as above, through the pump: the channel's endpoint opens exchange 2 alone, the unit is cut
/// as its reply ends, and the held channel's next message is never delivered to the plane (the pump ends the
/// session `R_BUDGET` before its next wait), so nothing that delivery would open can go out.
#[test]
fn a_cut_on_the_inner_effects_stops_the_next_delivery_the_pump_would_make() {
    let effects = Metered::default();
    let (ran, sent, handed) = held_session_opening(&effects, Some(6), &[2]);
    let sent: Vec<u32> = sent.iter().map(|(id, ..)| *id).collect();
    assert_eq!(sent, [2], "exchange 2 went out before the cut");
    assert_eq!(effects.dials.load(Ordering::SeqCst), 2);
    assert!(
        !handed.iter().any(|(from, exchange, flags, bytes)| {
            (*from, *exchange, *flags) == (FROM_UPSTREAM, 1, P_TEXT | P_FIN) && bytes == b"answer"
        }),
        "the held channel's next message never reaches the plane once the unit is cut: {handed:?}"
    );
    assert_eq!(handed.len(), 6, "nothing after the cut: {handed:?}");
    assert!(
        matches!(
            ran,
            Err(SessionError::CoreRefused(
                busbar_plugin_sdk::fail::refused::R_BUDGET
            ))
        ),
        "the session ends on its cut: {:?}",
        ran.map(|r| statuses(&r.client))
    );
}

// ---- a held session's core end (its cut) lets a carry in flight go at once (ADMITTED-UNIT c5) -------------------

/// Sets its flag once dropped: what holds it (a held follow, a held reply's reader) was let go.
struct DropFlag(Arc<std::sync::atomic::AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A held reply's reader whose far end never sends its body: asked for its next piece, it fires the held
/// session's `cut` (its key revoked, a drain, its owner retired) and never answers. `_flag` is set once the
/// reply is let go.
struct HeldRest {
    cut: tokio_util::sync::CancellationToken,
    _flag: DropFlag,
}

impl crate::plane_driver::port_upstream::UpChunks for HeldRest {
    fn next(
        &mut self,
    ) -> impl std::future::Future<
        Output = Result<
            Option<crate::plane_driver::port_upstream::Chunk>,
            crate::plane_driver::port_upstream::SendFailed,
        >,
    > + Send {
        let cut = self.cut.clone();
        async move {
            cut.cancel();
            std::future::pending::<
                Result<
                    Option<crate::plane_driver::port_upstream::Chunk>,
                    crate::plane_driver::port_upstream::SendFailed,
                >,
            >()
            .await
        }
    }
}

/// The walk's carrier lent to a held session whose far end holds what the session awaits of it: with
/// `body_held` its follow is answered 200 and the reply's body is held ([`HeldRest`]); without, the follow
/// itself is held. Either way the held session's `cut` fires while it waits, and nothing more is answered.
/// `sent` = the ids of the exchanges sent; `dropped` = what was held was let go.
struct CutFar {
    body_held: bool,
    cut: tokio_util::sync::CancellationToken,
    sent: Vec<u32>,
    dropped: Arc<std::sync::atomic::AtomicBool>,
    /// Set: the held follow is not cut but its session revoked (core's end, `ClientSink::ending`), as core ends a
    /// session that is no media-owned call.
    revoke: Option<tokio::sync::watch::Sender<Option<SessionEnding>>>,
}

impl crate::plane_driver::port_upstream::UpSend for CutFar {
    type Rest<'a> = HeldRest;

    async fn open<'a>(
        &'a mut self,
        _: &'a Candidate,
        _: crate::plane_driver::port_session::UpExchange,
    ) -> Result<
        crate::plane_driver::port_upstream::UpOpen<Self::Rest<'a>>,
        crate::plane_driver::port_upstream::SendFailed,
    > {
        Err(crate::plane_driver::port_upstream::SendFailed)
    }

    async fn follow<'a>(
        &'a mut self,
        _: &'a Candidate,
        exchange: crate::plane_driver::port_session::UpExchange,
    ) -> Result<
        crate::plane_driver::port_upstream::UpOpen<Self::Rest<'a>>,
        crate::plane_driver::port_upstream::SendFailed,
    > {
        self.sent.push(exchange.id);
        let flag = DropFlag(Arc::clone(&self.dropped));
        if self.body_held {
            return Ok(crate::plane_driver::port_upstream::UpOpen {
                status: 200,
                headers: Vec::new(),
                rest: HeldRest {
                    cut: self.cut.clone(),
                    _flag: flag,
                },
            });
        }
        let _flag = flag;
        // The held session is cut (or revoked) while the far end holds the follow; the far end never answers it
        // (only the carrier's own timeout would end it).
        match &self.revoke {
            Some(revoke) => {
                revoke.send_modify(|ending| {
                    *ending = Some(SessionEnding {
                        reason: busbar_plugin_sdk::plane::END_REVOKED,
                        remaining: Duration::ZERO,
                    });
                });
            }
            None => self.cut.cancel(),
        }
        std::future::pending().await
    }
}

/// A further exchange the plane opened on `id`, for the walk's served member.
fn further(id: u32) -> crate::plane_driver::port_session::UpExchange {
    crate::plane_driver::port_session::UpExchange {
        id,
        method: Some("POST".into()),
        path: Some("/messages".into()),
        body: b"request".to_vec(),
        end: true,
        ..crate::plane_driver::port_session::UpExchange::default()
    }
}

/// What a bounded carry came to: `Err` = it was still waiting at the bound.
type Carried = Result<Result<(), SessionError>, tokio::time::error::Elapsed>;

/// Carries exchanges 2 and 3 to a far end that holds the first (`body_held`: its reply's body; else the
/// follow itself) while the held session's cut fires, bounded so an unraced carry fails rather than hangs:
/// what carry came to, what was sent, whether what was held was let go, and every piece the plane was handed.
fn carry_cut_mid_flight(body_held: bool) -> (Carried, Vec<u32>, bool, Handed) {
    carry_mid_flight(body_held, false)
}

/// A client side with core's end of its request (`ClientSink::ending`): what it is handed is taken.
struct EndingClient(tokio::sync::watch::Receiver<Option<SessionEnding>>);

impl crate::plane_driver::port_session::ClientSink for EndingClient {
    fn ending(&self) -> Option<tokio::sync::watch::Receiver<Option<SessionEnding>>> {
        Some(self.0.clone())
    }

    fn poll_items(
        &self,
        _: &mut std::task::Context<'_>,
        items: &mut Vec<ToClient>,
    ) -> std::task::Poll<bool> {
        items.clear();
        std::task::Poll::Ready(true)
    }
}

struct EndingEffects(EndingClient);

impl Effects for EndingEffects {
    fn emit(&self, _: u64, _: &[u8]) {}

    fn client(&self) -> Option<&dyn crate::plane_driver::port_session::ClientSink> {
        Some(&self.0)
    }
}

/// [`carry_cut_mid_flight`]; `revoked`: the far end holding the follow revokes the session (core's end on its
/// client side) instead of cutting it, as core ends a held session that is no media-owned call.
fn carry_mid_flight(body_held: bool, revoked: bool) -> (Carried, Vec<u32>, bool, Handed) {
    let (revoke, ending) = tokio::sync::watch::channel(None);
    let ending = EndingEffects(EndingClient(ending));
    let effects: &dyn Effects = if revoked { &ending } else { &Quiet };
    let plane = plane(Vec::new(), Vec::new());
    let store = Store;
    let resolver = Resolver::new(&store, Some([1; 32]));
    let cut = tokio_util::sync::CancellationToken::new();
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut far = CutFar {
        body_held,
        cut: cut.clone(),
        sent: Vec::new(),
        dropped: Arc::clone(&dropped),
        revoke: revoked.then_some(revoke),
    };
    let member = candidate("member");
    let (mut task, first) =
        crate::plane_driver::port_session::Task::begin(&plane, &req(), b"{}", &Quiet).unwrap();
    finish(task.resolve(first, &mut Vec::new(), &resolver, &Quiet)).unwrap();
    let mut ran = Ran::default();
    let mut follow = Some(super::Follow {
        send: &mut far,
        member: &member,
    });
    // The bound is made inside the runtime `finish` builds: a `timeout` made outside it has no timer to register
    // with. Were the carry unraced, the bound elapses (`Err(Elapsed)`) and the callers' assertions fail.
    let out = finish(async {
        tokio::time::timeout(
            Duration::from_secs(5),
            super::CarrierSession::carry(
                &mut task,
                &mut ran,
                &resolver,
                effects,
                &NoBooks,
                &mut follow,
                vec![further(2), further(3)],
                Some(&cut),
            ),
        )
        .await
    });
    let handed = std::mem::take(&mut *plane.log.lock().unwrap());
    (out, far.sent, dropped.load(Ordering::SeqCst), handed)
}

/// ADMITTED-UNIT c5 (reviewer 1, 07:24; 2A-sec 07:17: a revoked or drained call ends at once): a held session
/// whose far end holds the follow it sent (`UpSend::follow`, bounded only by the carrier's own timeout) lets it go
/// at the session's cut. Carry returns at once (the hold loop then ends the session once, through its own cut and
/// core-end arms), the held follow is dropped, the queued exchange 3 is never sent and the plane is handed
/// nothing. Bounded: were the follow unraced, carry would wait out the bound and fail here.
#[test]
fn a_held_session_cut_while_its_far_end_holds_a_follow_lets_the_follow_go_at_the_cut() {
    let (out, sent, dropped, handed) = carry_cut_mid_flight(false);
    assert!(
        matches!(out, Ok(Ok(()))),
        "carry returns at the cut, not when the far end lets go: {out:?}"
    );
    assert!(dropped, "the held follow was let go at the cut");
    assert_eq!(sent, [2], "nothing is sent after the cut");
    assert!(
        handed.is_empty(),
        "nothing of the held follow reaches the plane: {handed:?}"
    );
}

/// ADMITTED-UNIT c5: as above, the far end answering the follow's head and then holding its body: the reply in
/// hand is dropped at the cut (no P_END, no P_ERROR is handed for it), carry returns at once and exchange 3 is
/// never sent.
#[test]
fn a_held_session_cut_while_its_far_end_holds_a_reply_body_lets_the_reply_go_at_the_cut() {
    let (out, sent, dropped, handed) = carry_cut_mid_flight(true);
    assert!(
        matches!(out, Ok(Ok(()))),
        "carry returns at the cut, not when the far end lets go: {out:?}"
    );
    assert!(dropped, "the held reply was let go at the cut");
    assert_eq!(sent, [2], "nothing is sent after the cut");
    let pieces: Vec<(u32, u32, u32)> = handed
        .iter()
        .map(|(from, exchange, flags, _)| (*from, *exchange, *flags))
        .collect();
    assert_eq!(
        pieces,
        [(FROM_UPSTREAM, 2, busbar_plugin_sdk::plane::P_HEAD)],
        "exchange 2's head alone reaches the plane; nothing after the cut"
    );
}

/// ADMITTED-UNIT c5, reviewer 1 07:39 c1: core's end on the client side (`core_ending`, a revocation or a drain)
/// is raced as well as the cut (here never fired). Revoked while its far end holds the follow it sent, it lets
/// the follow go at once: carry returns (the hold loop then ends the session once, through `ending_with_drain`),
/// the held follow is dropped, exchange 3 is never sent and the plane is handed nothing. Bounded: were the
/// follow raced against the cut alone, carry would wait out the bound and fail here.
#[test]
fn a_held_session_revoked_while_its_far_end_holds_a_follow_lets_the_follow_go_at_once() {
    let (out, sent, dropped, handed) = carry_mid_flight(false, true);
    assert!(
        matches!(out, Ok(Ok(()))),
        "carry returns at the revocation, not when the far end lets go: {out:?}"
    );
    assert!(dropped, "the held follow was let go at the revocation");
    assert_eq!(sent, [2], "nothing is sent after the revocation");
    assert!(
        handed.is_empty(),
        "nothing of the held follow reaches the plane: {handed:?}"
    );
}

/// ADMITTED-UNIT c5, reviewer 1 07:45 c3: a held session that is no media-owned call is ended by core through its
/// cut alone (a revoked request is cancelled; a connection that ended never cuts an answered stream), so carry
/// races the cut for every held session. Cut while its far end holds the follow it sent, it lets the follow go at
/// once: carry returns, the held follow is dropped, exchange 3 is never sent and the plane is handed nothing.
/// Bounded: were the cut raced for media-owned calls only, carry would wait out the bound and fail here.
#[test]
fn a_held_session_that_is_no_media_owned_call_cut_mid_follow_lets_the_follow_go_at_the_cut() {
    let (out, sent, dropped, handed) = carry_mid_flight(false, false);
    assert!(
        matches!(out, Ok(Ok(()))),
        "carry returns at the cut, not when the far end lets go: {out:?}"
    );
    assert!(dropped, "the held follow was let go at the cut");
    assert_eq!(sent, [2], "nothing is sent after the cut");
    assert!(
        handed.is_empty(),
        "nothing of the held follow reaches the plane: {handed:?}"
    );
}

// ---- a rendezvous exchange's carry (D-MEDIA-GENERIC-PATH: MSG_FLUSH / MSG_PACED, pieces both ways) --------------

/// What the plane sent on the rendezvous exchange: (stream, flags, bytes).
type SentLog = Arc<Mutex<Vec<(u64, u32, Vec<u8>)>>>;
/// What a rendezvous session returned and what reached its leg (exchange, flags, bytes).
type LegRun = (Result<Ran, SessionError>, Vec<(u64, u32, Vec<u8>)>);

/// The test double of the media bridge a session holds under its RV_ACCEPT exchange: it hands the session its
/// pieces in order, then its end, and keeps what the plane carried through it.
struct FakeLeg {
    pieces: VecDeque<ChannelMsg>,
    sent: SentLog,
    /// The kind each stream's head stated (stream, SK_*).
    kinds: &'static [(u64, u32)],
}

impl crate::plane_driver::port_channels::Held for FakeLeg {
    fn send<'a>(&'a mut self, _: &'a [u8], _: bool) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Invalid)))
    }
    fn carry<'a>(
        &'a mut self,
        message: &'a [u8],
        stream: u64,
        flags: u32,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        self.sent
            .lock()
            .unwrap()
            .push((stream, flags, message.to_vec()));
        Box::pin(std::future::ready(Ok(())))
    }
    fn ready(&mut self, _: &[u8]) -> Result<(), RecordsDenied> {
        Ok(())
    }
    fn rendezvous(&self) -> bool {
        true
    }
    fn stream_kind(&self, stream: u64) -> Option<u32> {
        self.kinds
            .iter()
            .find(|(s, _)| *s == stream)
            .map(|(_, kind)| *kind)
    }
    fn recv(&mut self) -> BoxFut<'_, Option<ChannelMsg>> {
        let next = self.pieces.pop_front().unwrap_or(ChannelMsg::Ended);
        Box::pin(std::future::ready(Some(next)))
    }
}

/// The intent host of a seat with a media carrier: RV_ACCEPT answers `local-answer` and holds `leg`; the rest is
/// [`Store`]'s.
struct MediaStore {
    leg: Mutex<Option<FakeLeg>>,
}

impl IntentHost for MediaStore {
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
    // The generation's declaration the resolver re-checks before the carrier (row k1): the call shape.
    fn route_media(&self, _: u32) -> Option<busbar_ports::plane::RouteMedia> {
        Some(CALL)
    }
    fn rendezvous_accept<'a>(
        &'a self,
        _: u32,
        _: &'a str,
    ) -> BoxFut<'a, Result<crate::plane_driver::port_intents::RendezvousAnswer, RecordsDenied>>
    {
        let leg = self.leg.lock().unwrap().take();
        Box::pin(std::future::ready(match leg {
            Some(leg) => Ok((
                Box::from("local-answer"),
                Box::new(leg) as Box<dyn crate::plane_driver::port_channels::Held>,
            )),
            None => Err(RecordsDenied::Unavailable),
        }))
    }
}

/// Runs `plane` (whose request states RV_ACCEPT on exchange 3) as one session over a seat whose carrier holds
/// `leg` for it: what the session returned and what reached the leg.
fn run_rendezvous(plane: &Plane, leg: FakeLeg) -> LegRun {
    let sent = Arc::clone(&leg.sent);
    let rig = rig(FakeChannels::default(), &["member"]);
    let session = rig.carrier.session_with_budget(Some(rig.budget.unit()));
    let store = MediaStore {
        leg: Mutex::new(Some(leg)),
    };
    // A verified caller: only one ever causes a media session (D-ANON-MINT-NO-DIAL).
    let resolver = Resolver::new(&store, Some([1; 32]))
        .with_principal("alice", b"")
        .with_channels(&session.host);
    let refusals = CoreRefusals::new();
    // MEDIA-ANSWER-FIRST R2: the leg carries content only once a walk admitted a member, so the session
    // forwards and walks to `member` first (its reply: P_HEAD and P_END on exchange 0).
    let mut picks = Picks {
        queue: VecDeque::from([candidate("member")]),
        said: Vec::new(),
    };
    let mut far = CallFar {
        sent: Vec::new(),
        called: Arc::default(),
        body: b"",
    };
    let drive = Drive {
        resolver: &resolver,
        members: Some(&mut picks),
        send: Some(&mut far),
        protocol: "x",
        refusals: &refusals,
        effects: &Quiet,
        books: &NoBooks,
        carrier: Some(&session),
    };
    let ran = finish(run_session(plane, &req(), b"{}", drive));
    let sent = sent.lock().unwrap().clone();
    (ran, sent)
}

/// A leg that hands the session one stream head (stream 0, FROM_CLIENT), then closes.
fn headed_leg(kinds: &'static [(u64, u32)]) -> FakeLeg {
    use busbar_plugin_sdk::plane::{FROM_CLIENT, P_HEAD};
    FakeLeg {
        pieces: VecDeque::from([ChannelMsg::Piece {
            from: FROM_CLIENT,
            flags: P_HEAD,
            bytes: b"stream head".to_vec().into(),
        }]),
        sent: Arc::default(),
        kinds,
    }
}

/// Runs a caller whose leg hands it one stream head and whose plane answers that head with an EX_MSG on exchange 3
/// carrying `flags` and `bytes`: what the session returned and what reached the leg.
fn carry_on_a_stream_of_kind(
    kinds: &'static [(u64, u32)],
    flags: u32,
    bytes: &'static [u8],
) -> LegRun {
    // P_RENDEZVOUS; the walk's reply (P_HEAD: the client response, P_END); the leg's head; the leg closed.
    let mut plane = plane(
        vec![It::Rendezvous, It::Forward],
        vec![
            vec![],
            vec![It::Respond(200), It::End],
            vec![],
            vec![It::ExMsg(3, flags, bytes)],
            vec![It::Finish],
        ],
    );
    plane.upstream = call_request();
    run_rendezvous(&plane, headed_leg(kinds))
}

/// A flush on a stream whose head stated a media line (SK_MEDIA) reaches the leg with MSG_FLUSH and no payload.
#[test]
fn a_flush_on_a_media_stream_of_a_rendezvous_reaches_the_leg() {
    use busbar_plugin_sdk::plane::{MSG_FLUSH, SK_MEDIA};
    let (ran, sent) = carry_on_a_stream_of_kind(&[(0, SK_MEDIA)], MSG_FLUSH, b"");
    assert!(ran.is_ok(), "a flush on a media stream is no fault");
    assert_eq!(sent, [(0, MSG_FLUSH, Vec::new())]);
}

/// A paced frame on a media stream reaches the leg with its flags.
#[test]
fn a_paced_frame_on_a_media_stream_of_a_rendezvous_reaches_the_leg() {
    use busbar_plugin_sdk::plane::{MSG_BINARY, MSG_PACED, SK_MEDIA};
    let (ran, sent) = carry_on_a_stream_of_kind(&[(0, SK_MEDIA)], MSG_BINARY | MSG_PACED, b"opus");
    assert!(ran.is_ok());
    assert_eq!(sent, [(0, MSG_BINARY | MSG_PACED, b"opus".to_vec())]);
}

/// MSG_FLUSH off a media stream is FAULT: on a rendezvous stream whose head stated a data channel (SK_CHANNEL), or
/// one no head announced, the session is cut with BadRecords and nothing reaches the leg. MSG_PACED likewise.
#[test]
fn a_flush_or_paced_frame_off_a_media_stream_of_a_rendezvous_is_a_fault() {
    use busbar_plugin_sdk::plane::{MSG_BINARY, MSG_FLUSH, MSG_PACED, SK_CHANNEL};
    const CHANNEL_HEAD: &[(u64, u32)] = &[(0, SK_CHANNEL)];
    const NO_HEAD: &[(u64, u32)] = &[];
    const EMPTY: &[u8] = b"";
    const FRAME: &[u8] = b"x";
    for (kinds, flags, bytes) in [
        (CHANNEL_HEAD, MSG_FLUSH, EMPTY),
        (NO_HEAD, MSG_FLUSH, EMPTY),
        (CHANNEL_HEAD, MSG_BINARY | MSG_PACED, FRAME),
        (NO_HEAD, MSG_BINARY | MSG_PACED, FRAME),
    ] {
        let (ran, sent) = carry_on_a_stream_of_kind(kinds, flags, bytes);
        assert!(
            matches!(ran, Err(SessionError::Violation(Violation::BadRecords))),
            "flags {flags:#x} on {kinds:?} is FAULT"
        );
        assert!(sent.is_empty(), "nothing reached the leg");
    }
}

/// MSG_FLUSH or MSG_PACED on an exchange that holds no rendezvous (a channel, or nothing) is FAULT.
#[test]
fn a_flush_or_paced_frame_off_a_rendezvous_exchange_is_a_fault() {
    use busbar_plugin_sdk::plane::{MSG_BINARY, MSG_FLUSH, MSG_PACED};
    for (exchange, flags) in [
        (1, MSG_FLUSH),
        (1, MSG_BINARY | MSG_PACED),
        (5, MSG_FLUSH),
        (5, MSG_BINARY | MSG_PACED),
    ] {
        let rig = rig(FakeChannels::default(), &["member"]);
        let plane = plane(
            vec![It::Channel],
            vec![vec![
                It::ExMsg(exchange, flags, b""),
                It::Respond(200),
                It::End,
                It::Finish,
            ]],
        );
        let ran = run(&rig, &plane, Some("member"));
        assert!(
            matches!(ran, Err(SessionError::Violation(Violation::BadRecords))),
            "flags {flags:#x} on exchange {exchange} is FAULT"
        );
        let written = rig
            .channels
            .writes
            .lock()
            .unwrap()
            .iter_mut()
            .any(|queue| queue.try_recv().is_ok());
        assert!(!written, "nothing reached the channel");
    }
}

/// A piece of the leg reaches the plane on the rendezvous exchange FROM_CLIENT (an accepted leg), the plane's
/// EX_MSG on that exchange reaches the leg with its stream and flags, and the leg's close ends the exchange with
/// P_ERROR: the bridge is let go.
#[test]
fn a_legs_piece_reaches_the_plane_and_a_closed_leg_ends_the_exchange_with_p_error() {
    use busbar_plugin_sdk::plane::{
        FROM_CLIENT, MSG_BINARY, P_END, P_HEAD, P_RENDEZVOUS, SK_MEDIA,
    };
    let mut plane = plane(
        vec![It::Rendezvous, It::Forward],
        vec![
            // piece 1: P_RENDEZVOUS, the local description.
            vec![],
            // pieces 2, 3: the walk's reply (its head: the client response; its end).
            vec![It::Respond(200), It::Body(b"answered"), It::End],
            vec![],
            // piece 2: the leg's stream head; the plane sends a frame back on the exchange.
            vec![It::ExMsg(3, MSG_BINARY, b"frame up")],
            // piece 3: the leg closed.
            vec![It::Finish],
        ],
    );
    plane.upstream = call_request();
    let (ran, sent) = run_rendezvous(&plane, headed_leg(&[(0, SK_MEDIA)]));
    let ran = ran.unwrap();
    let log = plane.log.lock().unwrap().clone();
    let seen: Vec<(u32, u32, u32)> = log.iter().map(|(f, e, p, _)| (*f, *e, *p)).collect();
    assert_eq!(
        seen,
        [
            (FROM_CORE, 3, P_RENDEZVOUS),
            (FROM_UPSTREAM, 0, P_HEAD),
            (FROM_UPSTREAM, 0, P_END),
            (FROM_CLIENT, 3, P_HEAD),
            (FROM_CORE, 3, P_ERROR)
        ]
    );
    assert_eq!(log[0].3, b"local-answer");
    assert_eq!(log[3].3, b"stream head");
    assert_eq!(sent, [(0, MSG_BINARY, b"frame up".to_vec())]);
    assert!(ran.finished);
    assert_eq!(statuses(&ran.client), ["head 200", "body answered", "end"]);
}

/// A dialled leg's piece reaches the plane FROM_UPSTREAM: the side the holder states is the one delivered.
#[test]
fn a_piece_the_holder_states_from_upstream_reaches_the_plane_from_upstream() {
    use busbar_plugin_sdk::plane::{P_BINARY, P_END, P_FIN, P_HEAD, P_RENDEZVOUS, SK_MEDIA};
    let mut plane = plane(
        vec![It::Rendezvous, It::Forward],
        vec![
            vec![],
            vec![It::Respond(200), It::End],
            vec![],
            vec![],
            vec![It::Finish],
        ],
    );
    plane.upstream = call_request();
    let leg = FakeLeg {
        pieces: VecDeque::from([ChannelMsg::Piece {
            from: FROM_UPSTREAM,
            flags: P_BINARY | P_FIN,
            bytes: b"frame".to_vec().into(),
        }]),
        sent: Arc::default(),
        kinds: &[(0, SK_MEDIA)],
    };
    let (ran, _) = run_rendezvous(&plane, leg);
    assert!(ran.is_ok());
    let log = plane.log.lock().unwrap().clone();
    let seen: Vec<(u32, u32, u32)> = log.iter().map(|(f, e, p, _)| (*f, *e, *p)).collect();
    assert_eq!(
        seen,
        [
            (FROM_CORE, 3, P_RENDEZVOUS),
            (FROM_UPSTREAM, 0, P_HEAD),
            (FROM_UPSTREAM, 0, P_END),
            (FROM_UPSTREAM, 3, P_BINARY | P_FIN),
            (FROM_CORE, 3, P_ERROR)
        ]
    );
}

// ---- a committed carrier hold is a live session's unit (SESSION-BUDGET-CUT) -------------------------------------

/// The money of one unit as the port driver's books answer it: a running checkpoint of a request unit finishes
/// (`Continue`), so a dry hard budget cuts the unit only once it is marked a live session's
/// ([`Effects::session_live`]) and its usage is judged again after that ([`Effects::observed_usage`]).
#[derive(Default)]
struct HoldMoney {
    live: std::sync::atomic::AtomicBool,
    /// The unit's hard budget is dry (raised at the start, or by the plane's `cut_on` mid-hold).
    dry: Arc<std::sync::atomic::AtomicBool>,
    cut: std::sync::atomic::AtomicBool,
}

impl Effects for HoldMoney {
    fn emit(&self, _: u64, _: &[u8]) {}

    fn observed_usage(&self, _: &SessionUsage) {
        if self.live.load(Ordering::SeqCst) && self.dry.load(Ordering::SeqCst) {
            self.cut.store(true, Ordering::SeqCst);
        }
    }

    fn budget_cut(&self) -> bool {
        self.cut.load(Ordering::SeqCst)
    }

    fn session_live(&self) {
        self.live.store(true, Ordering::SeqCst);
    }
}

/// An accepted media session's leg: it closes at once (`closes_now`) or stays up; `dropped` is raised when the
/// bridge holding it is let go.
struct HeldLeg {
    closes_now: bool,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for HeldLeg {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl crate::media::DatagramLeg for HeldLeg {
    fn settled(&self) -> BoxFut<'_, Result<crate::media::Lines, RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }

    fn answer<'a>(&'a self, _: &'a str) -> BoxFut<'a, Result<crate::media::Lines, RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }

    fn close(&self) {}

    fn closed(&self) -> BoxFut<'_, ()> {
        if self.closes_now {
            Box::pin(std::future::ready(()))
        } else {
            Box::pin(std::future::pending())
        }
    }
}

struct HeldCarrier {
    closes_now: bool,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl crate::media::DatagramCarrier for HeldCarrier {
    fn accept<'a>(
        &'a self,
        _: u32,
        _: &'a str,
    ) -> BoxFut<'a, Result<crate::media::Carried, RecordsDenied>> {
        let leg: Box<dyn crate::media::DatagramLeg> = Box::new(HeldLeg {
            closes_now: self.closes_now,
            dropped: Arc::clone(&self.dropped),
        });
        Box::pin(std::future::ready(Ok((Box::<str>::from("answer"), leg))))
    }

    fn dial<'a>(
        &'a self,
        _: u32,
        _: &'a [u8],
    ) -> BoxFut<'a, Result<crate::media::Carried, RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Unavailable)))
    }
}

/// What a session holds past its request, besides what its request items state.
#[derive(Clone)]
struct HeldMedia {
    closes_now: bool,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

/// Runs `plane`'s request, then (with `media`) holds an accepted media bridge under exchange 1 as an accepted
/// RENDEZVOUS does (`MediaHeld`), then pumps the held session on `money`. Returns the pump's result and how many
/// holds remain.
fn pump_on_money(
    rig: &Rig,
    plane: &Plane,
    money: &HoldMoney,
    media: Option<HeldMedia>,
) -> (Result<(), SessionError>, usize) {
    use crate::plane_driver::port_session::Task;
    let session = rig.carrier.session_with_budget(Some(rig.budget.unit()));
    session.map.point("member");
    let store = Store;
    let resolver = Resolver::new(&store, Some([1; 32])).with_channels(&session.host);
    finish(async {
        let (mut task, first) = Task::begin(plane, &req(), b"{}", money).unwrap();
        let mut ran = Ran::default();
        super::CarrierSession::apply(&mut task, first, &mut ran, &resolver, money, &NoBooks)
            .await
            .unwrap();
        if let Some(media) = media {
            let rendezvous = crate::media::Rendezvous::new(HeldCarrier {
                closes_now: media.closes_now,
                dropped: media.dropped,
            });
            let (_, bridge) = rendezvous.accept(1, "offer").await.unwrap();
            task.held.insert(
                1,
                Box::new(crate::plane_driver::port_services::MediaHeld::new(bridge)),
            );
        }
        assert!(
            !money.live.load(Ordering::SeqCst),
            "the request alone does not mark the unit live"
        );
        let result = session
            .pump(&mut task, &mut ran, &resolver, money, &NoBooks)
            .await;
        (result, task.held.len())
    })
}

fn budget_ending() -> (u32, u32, u32, Vec<u8>) {
    (
        FROM_CORE,
        0,
        busbar_plugin_sdk::plane::P_ENDING,
        ending_bytes(busbar_plugin_sdk::plane::END_BUDGET_EXHAUSTED),
    )
}

fn cut_at_budget(result: &Result<(), SessionError>) -> bool {
    matches!(
        result,
        Err(SessionError::CoreRefused(
            busbar_plugin_sdk::fail::refused::R_BUDGET
        ))
    )
}

/// SESSION-BUDGET-CUT on every kind of carrier hold (a held channel, a media bridge such as a placed call's, a
/// WAKE_AT, a DETACH): the committed hold marks its unit a live session's and judges the usage already stated
/// again, so a budget its request already dried cuts the held session before its first wait (P_ENDING
/// END_BUDGET_EXHAUSTED, refused `R_BUDGET`, every hold let go) instead of holding it to its bound.
#[test]
fn a_committed_carrier_hold_is_a_live_session_cut_at_a_dry_budget() {
    for hold in ["channel", "media", "wake_at", "detach"] {
        let rig = rig(
            FakeChannels {
                preload: Mutex::new(vec![ChannelMsg::Message(b"later".to_vec().into())]),
                ..FakeChannels::default()
            },
            &["member"],
        );
        let (request, pieces, attach) = match hold {
            "channel" => (vec![It::Channel], vec![vec![], vec![It::Finish]], 1),
            "media" => (vec![], vec![vec![It::Finish]], 0),
            "wake_at" => (vec![It::WakeAt(0)], vec![vec![It::Finish]], 0),
            _ => (vec![It::Detach(0)], vec![vec![It::Finish]], 0),
        };
        let mut plane = plane(request, pieces);
        plane.ending = true;
        let money = HoldMoney::default();
        money.dry.store(true, Ordering::SeqCst);
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        // The media bridge closes at once: unmarked, the pump would deliver its end instead of cutting it.
        let media = (hold == "media").then(|| HeldMedia {
            closes_now: true,
            dropped: Arc::clone(&dropped),
        });
        let (result, held) = pump_on_money(&rig, &plane, &money, media);
        assert!(
            money.live.load(Ordering::SeqCst),
            "{hold}: the committed hold marks its unit a live session's"
        );
        assert!(
            cut_at_budget(&result),
            "{hold}: the held session is cut at the dry budget: {result:?}"
        );
        assert_eq!(held, 0, "{hold}: the cut hold lets everything it held go");
        if hold == "media" {
            assert!(
                dropped.load(Ordering::SeqCst),
                "media: the cut lets the media bridge go, so no more media flows"
            );
        }
        let log = plane.log.lock().unwrap();
        assert_eq!(
            log.len(),
            attach + 1,
            "{hold}: only the ending reaches the plane after the request: {log:?}"
        );
        assert_eq!(log[attach], budget_ending(), "{hold}");
    }
}

/// SESSION-BUDGET-CUT mid-hold: every later running checkpoint of a held unit is a live session's, so a budget
/// that dries at a delivery cuts the held session at that checkpoint, before its next delivery: a held channel
/// (its second message never reaches the plane) and a held media bridge woken by its timer (its second wake never
/// comes, the bridge is let go).
#[test]
fn a_held_session_whose_budget_dries_mid_hold_is_cut_at_that_checkpoint() {
    for hold in ["channel", "media"] {
        let rig = rig(
            FakeChannels {
                preload: Mutex::new(vec![
                    ChannelMsg::Message(b"one".to_vec().into()),
                    ChannelMsg::Message(b"two".to_vec().into()),
                ]),
                ..FakeChannels::default()
            },
            &["member"],
        );
        let money = HoldMoney::default();
        let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let (request, pieces, dries_at, media) = match hold {
            // attach, then "one" (the budget dries there), then "two" (never, once cut).
            "channel" => (
                vec![It::Channel],
                vec![vec![], vec![], vec![It::Finish]],
                2,
                None,
            ),
            // the first P_TIMER (the budget dries there) asks for another, which never comes once cut.
            _ => (
                vec![It::WakeAt(0)],
                vec![vec![It::WakeAt(0)], vec![It::Finish]],
                1,
                Some(HeldMedia {
                    closes_now: false,
                    dropped: Arc::clone(&dropped),
                }),
            ),
        };
        let mut plane = plane(request, pieces);
        plane.ending = true;
        plane.cut_on = Some((dries_at, Arc::clone(&money.dry)));
        let (result, held) = pump_on_money(&rig, &plane, &money, media);
        assert!(
            cut_at_budget(&result),
            "{hold}: the held session is cut at the checkpoint that dried its budget: {result:?}"
        );
        assert_eq!(held, 0, "{hold}: the cut hold lets everything it held go");
        if hold == "media" {
            assert!(
                dropped.load(Ordering::SeqCst),
                "media: the cut lets the media bridge go, so no more media flows"
            );
        }
        let log = plane.log.lock().unwrap();
        assert_eq!(
            log.len(),
            dries_at + 1,
            "{hold}: the delivery that dried the budget, then the ending only: {log:?}"
        );
        assert_eq!(log[dries_at], budget_ending(), "{hold}");
        if hold == "channel" {
            assert_eq!(
                log[1],
                (FROM_UPSTREAM, 1, P_TEXT | P_FIN, b"one".to_vec()),
                "channel: the first message was delivered"
            );
        }
    }
}

// ---- MEDIA-ANSWER-FIRST: the one deferred FORWARD after the client response, on a held accepted rendezvous ------

/// The caller's accepted bridge: it hands the session `pieces` in order, then stays up until the far end has
/// been called (`called`), then ends. `dropped` is raised when core lets the bridge go.
struct CallLeg {
    pieces: VecDeque<ChannelMsg>,
    called: Arc<tokio::sync::Notify>,
    dropped: Arc<std::sync::atomic::AtomicBool>,
}

impl Drop for CallLeg {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

impl crate::plane_driver::port_channels::Held for CallLeg {
    fn send<'a>(&'a mut self, _: &'a [u8], _: bool) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Err(RecordsDenied::Invalid)))
    }
    fn carry<'a>(
        &'a mut self,
        _: &'a [u8],
        _: u64,
        _: u32,
    ) -> BoxFut<'a, Result<(), RecordsDenied>> {
        Box::pin(std::future::ready(Ok(())))
    }
    fn ready(&mut self, _: &[u8]) -> Result<(), RecordsDenied> {
        Ok(())
    }
    fn rendezvous(&self) -> bool {
        true
    }
    fn stream_kind(&self, _: u64) -> Option<u32> {
        None
    }
    fn recv(&mut self) -> BoxFut<'_, Option<ChannelMsg>> {
        if let Some(next) = self.pieces.pop_front() {
            return Box::pin(std::future::ready(Some(next)));
        }
        let called = Arc::clone(&self.called);
        Box::pin(async move {
            called.notified().await;
            Some(ChannelMsg::Ended)
        })
    }
}

/// The intent host of a seat on the call route ([`CALL`]): RV_ACCEPT answers `local-answer` and holds `leg`
/// (none = the accept is unavailable and nothing is held); `accepts` counts the accepts core asked for.
struct CallStore {
    leg: Mutex<Option<CallLeg>>,
    accepts: AtomicUsize,
}

impl IntentHost for CallStore {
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
    fn route_media(&self, _: u32) -> Option<busbar_ports::plane::RouteMedia> {
        Some(CALL)
    }
    fn rendezvous_accept<'a>(
        &'a self,
        _: u32,
        _: &'a str,
    ) -> BoxFut<'a, Result<crate::plane_driver::port_intents::RendezvousAnswer, RecordsDenied>>
    {
        self.accepts.fetch_add(1, Ordering::SeqCst);
        let leg = self.leg.lock().unwrap().take();
        Box::pin(std::future::ready(match leg {
            Some(leg) => Ok((
                Box::from("local-answer"),
                Box::new(leg) as Box<dyn crate::plane_driver::port_channels::Held>,
            )),
            None => Err(RecordsDenied::Unavailable),
        }))
    }
}

/// The far end of the call: every exchange it was sent, as (exchange id, path); each send wakes the caller's
/// leg (`called`) and is answered 201 with `body`, or refused (`refuse`: the member fails before its reply).
struct CallFar {
    sent: Vec<(u32, String)>,
    called: Arc<tokio::sync::Notify>,
    body: &'static [u8],
}

impl crate::plane_driver::port_upstream::UpSend for CallFar {
    type Rest<'a> = crate::plane_driver::port_upstream::Whole;

    async fn open<'a>(
        &'a mut self,
        _: &'a Candidate,
        exchange: crate::plane_driver::port_session::UpExchange,
    ) -> Result<
        crate::plane_driver::port_upstream::UpOpen<Self::Rest<'a>>,
        crate::plane_driver::port_upstream::SendFailed,
    > {
        self.sent.push((
            exchange.id,
            exchange.path.as_deref().unwrap_or_default().to_owned(),
        ));
        self.called.notify_one();
        if self.body == REFUSED {
            return Err(crate::plane_driver::port_upstream::SendFailed);
        }
        Ok(crate::plane_driver::port_upstream::UpReply {
            status: 201,
            headers: Vec::new(),
            body: self.body.to_vec(),
        }
        .opened())
    }

    async fn follow<'a>(
        &'a mut self,
        member: &'a Candidate,
        exchange: crate::plane_driver::port_session::UpExchange,
    ) -> Result<
        crate::plane_driver::port_upstream::UpOpen<Self::Rest<'a>>,
        crate::plane_driver::port_upstream::SendFailed,
    > {
        self.open(member, exchange).await
    }
}

/// The body that makes [`CallFar`] refuse the send (the member fails before its reply).
const REFUSED: &[u8] = b"<refused>";

/// The request the plane's `upstream` states for the call: the local offer, posted.
fn call_request() -> Vec<It> {
    vec![
        It::UpMethod("POST"),
        It::UpPath("/calls"),
        It::UpBody(b"local-offer"),
        It::UpEnd,
    ]
}

/// Books that keep every ending the unit was booked, and every audit row written on them (`action resource`).
#[derive(Default)]
struct Endings(Mutex<Vec<Ending>>, Mutex<Vec<String>>);

impl Books for Endings {
    fn ended(&self, ending: Ending, _: &SessionUsage) {
        self.0.lock().unwrap().push(ending);
    }
    fn audit(&self, row: &AuditRow) {
        self.1
            .lock()
            .unwrap()
            .push(format!("{} {}", row.action, row.resource));
    }
}

/// The walk of a call: the members it picks in order, or none, the walk's own judgement refusing it (`code`).
enum Walkers {
    Picks(Picks),
    Refusing(u32),
}

impl Members for Walkers {
    async fn next(&mut self, wants: &Wants) -> Option<Candidate> {
        match self {
            Self::Picks(picks) => picks.next(wants).await,
            Self::Refusing(_) => None,
        }
    }
    fn declined(&mut self, member: &Candidate) {
        if let Self::Picks(picks) = self {
            picks.declined(member);
        }
    }
    fn failed(&mut self, member: &Candidate, failure: &Failure) {
        if let Self::Picks(picks) = self {
            picks.failed(member, failure);
        }
    }
    fn served(&mut self, member: &Candidate) {
        if let Self::Picks(picks) = self {
            picks.served(member);
        }
    }
    fn refusal(&self) -> Option<u32> {
        match self {
            Self::Picks(_) => None,
            Self::Refusing(code) => Some(*code),
        }
    }
}

/// The walk over these members, in order.
fn picks(members: &[&str]) -> Walkers {
    Walkers::Picks(Picks {
        queue: members.iter().map(|name| candidate(name)).collect(),
        said: Vec::new(),
    })
}

/// How one call is placed.
struct Placed {
    plane: Plane,
    /// The caller's leg (its pieces before it waits for the far end), or none: the accept is unavailable.
    leg: Option<Vec<ChannelMsg>>,
    walk: Walkers,
    /// The far end's reply body ([`REFUSED`]: it refuses the send).
    body: &'static [u8],
    /// The runtime's clock is paused (it advances when the session waits on time alone).
    paused: bool,
}

impl Placed {
    fn new(plane: Plane) -> Self {
        Self {
            plane,
            leg: Some(Vec::new()),
            walk: picks(&["member"]),
            body: b"far-answer",
            paused: false,
        }
    }
}

/// What one placed call came to.
struct Call {
    ran: Result<Ran, SessionError>,
    /// What the far end was sent: (exchange id, path).
    sent: Vec<(u32, String)>,
    /// How the unit was booked.
    endings: Vec<Ending>,
    /// The far-end dials the unit was told of.
    dials: usize,
    /// The pieces the plane was handed: (from, exchange, flags).
    log: Vec<(u32, u32, u32)>,
    /// The P_ENDING pieces the plane was handed, with their bytes.
    endings_told: Vec<Vec<u8>>,
    /// The walk's verdicts (the picks' own record).
    said: Vec<String>,
    /// The accepts core asked the seat for.
    accepts: usize,
    /// Core let the caller's bridge go.
    bridge_dropped: bool,
    /// The audit rows written on the unit's books (`action resource`).
    audits: Vec<String>,
    /// How long the session ran on the runtime's clock (paused: the time it waited on time alone).
    held_for: Duration,
}

/// Runs one call as one session on a verified caller's seat on the call route, its unit metered by [`Metered`].
fn place(placed: Placed) -> Call {
    let effects = Metered::default();
    let mut call = place_on(placed, &effects);
    call.dials = effects.dials.load(Ordering::SeqCst);
    call
}

/// [`place`] under `effects` (its dials are not counted here).
fn place_on(placed: Placed, effects: &dyn Effects) -> Call {
    let Placed {
        mut plane,
        leg,
        mut walk,
        body,
        paused,
    } = placed;
    if plane.upstream.is_empty() {
        plane.upstream = call_request();
    }
    let rig = rig(FakeChannels::default(), &["member"]);
    let session = rig.carrier.session_with_budget(Some(rig.budget.unit()));
    let called = Arc::new(tokio::sync::Notify::new());
    let dropped = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let store = CallStore {
        leg: Mutex::new(leg.map(|pieces| CallLeg {
            pieces: pieces.into(),
            called: Arc::clone(&called),
            dropped: Arc::clone(&dropped),
        })),
        accepts: AtomicUsize::new(0),
    };
    let resolver = Resolver::new(&store, Some([1; 32]))
        .with_principal("alice", b"")
        .with_channels(&session.host);
    let refusals = CoreRefusals::new();
    let mut far = CallFar {
        sent: Vec::new(),
        called,
        body,
    };
    let books = Endings::default();
    let drive = Drive {
        resolver: &resolver,
        members: Some(&mut walk),
        send: Some(&mut far),
        protocol: "x",
        refusals: &refusals,
        effects,
        books: &books,
        carrier: Some(&session),
    };
    let (ran, held_for) = finish(async {
        if paused {
            tokio::time::pause();
        }
        let began = tokio::time::Instant::now();
        let ran = Box::pin(run_session(&plane, &req(), b"{}", drive)).await;
        (ran, began.elapsed())
    });
    let entries = plane.log.lock().unwrap().clone();
    Call {
        ran,
        sent: far.sent,
        endings: books.0.into_inner().unwrap(),
        audits: books.1.into_inner().unwrap(),
        dials: 0,
        log: entries
            .iter()
            .map(|(from, exchange, flags, _)| (*from, *exchange, *flags))
            .collect(),
        endings_told: entries
            .into_iter()
            .filter(|entry| entry.2 == busbar_plugin_sdk::plane::P_ENDING)
            .map(|entry| entry.3)
            .collect(),
        said: match walk {
            Walkers::Picks(picks) => picks.said,
            Walkers::Refusing(_) => Vec::new(),
        },
        accepts: store.accepts.load(Ordering::SeqCst),
        bridge_dropped: dropped.load(Ordering::SeqCst),
        held_for,
    }
}

/// The caller's offer accepted on exchange 3 and answered at once (RESPOND + BODY + END in the answer to core's
/// P_RENDEZVOUS) with a wake time for now, then the plane's answers to what follows (`after`, the P_TIMER first).
fn answered_first(after: Vec<Vec<It>>) -> Plane {
    let mut pieces = vec![vec![
        It::Respond(201),
        It::Body(b"local-answer"),
        It::End,
        It::WakeAt(0),
    ]];
    pieces.extend(after);
    plane(vec![It::Rendezvous], pieces)
}

fn faulted(call: &Call, violation: Violation) -> bool {
    matches!(&call.ran, Err(SessionError::Violation(v)) if *v == violation)
}

/// The one response the caller got, before any walk.
const ANSWER: [&str; 3] = ["head 201", "body local-answer", "end"];

/// 1. A session that holds no accepted rendezvous keeps today's rule, on a route that declares media sessions
///    and on one that declares none: a FORWARD in a `piece(FROM_CORE)` answer after its response ended is FAULT and
///    nothing reaches the far end.
#[test]
fn answer_first_a_forward_after_the_response_with_no_accepted_rendezvous_is_a_fault() {
    for undeclared in [false, true] {
        let mut plane = plane(
            vec![It::Respond(200), It::End, It::WakeAt(0)],
            vec![vec![It::Forward]],
        );
        plane.undeclared = undeclared;
        let call = place(Placed::new(plane));
        assert!(
            faulted(&call, Violation::LateForward),
            "undeclared {undeclared}: {:?}",
            call.ran.as_ref().err()
        );
        assert!(call.sent.is_empty(), "nothing reached the far end");
        assert_eq!(call.log, [(FROM_CORE, 0, P_TIMER)]);
    }
}

/// 2. An accepted rendezvous that is no longer open (the caller left: its leg closed; or its accept failed, so
///    nothing was ever held) is no held rendezvous: the FORWARD after the response is FAULT.
#[test]
fn answer_first_a_forward_after_the_response_once_the_rendezvous_closed_is_a_fault() {
    use busbar_plugin_sdk::plane::{P_RENDEZVOUS, P_RV_FAILED};
    // The caller left: the leg ends (P_ERROR on 3); the plane asks for a wake and forwards at it.
    let plane = plane(
        vec![It::Rendezvous],
        vec![
            vec![It::Respond(201), It::Body(b"local-answer"), It::End],
            vec![It::WakeAt(0)],
            vec![It::Forward],
        ],
    );
    let mut placed = Placed::new(plane);
    placed.leg = Some(vec![ChannelMsg::Ended]);
    let call = place(placed);
    assert!(
        faulted(&call, Violation::LateForward),
        "{:?}",
        call.ran.as_ref().err()
    );
    assert!(call.sent.is_empty());
    assert_eq!(
        call.log,
        [
            (FROM_CORE, 3, P_RENDEZVOUS),
            (FROM_CORE, 3, P_ERROR),
            (FROM_CORE, 0, P_TIMER)
        ]
    );
    // The accept failed (P_RV_FAILED): nothing was ever held.
    let mut placed = Placed::new(answered_first(vec![vec![It::Forward]]));
    placed.leg = None;
    let call = place(placed);
    assert!(faulted(&call, Violation::LateForward));
    assert!(call.sent.is_empty());
    assert_eq!(
        call.log,
        [(FROM_CORE, 3, P_RV_FAILED), (FROM_CORE, 0, P_TIMER)]
    );
}

/// 3. While the accepted rendezvous is held, the one deferred FORWARD after the response walks: the member is
///    admitted and called with the plane's request, its reply is fed to the plane, the unit is dialled and booked
///    once as ended, the client got exactly its one response, the unit's outcome is the walk's (completed: no
///    answer-first ending), and the session stays held until the bridge ends.
#[test]
fn answer_first_a_forward_after_the_response_on_a_held_rendezvous_walks_and_bills() {
    use busbar_plugin_sdk::plane::{P_HEAD, P_RENDEZVOUS};
    let call = place(Placed::new(answered_first(vec![vec![It::Forward]])));
    let ran = call.ran.expect("the call walks");
    assert_eq!(
        call.sent,
        [(0, "/calls".to_owned())],
        "the member is called"
    );
    assert_eq!(
        call.said,
        ["served member"],
        "the walk admitted and served it"
    );
    assert_eq!(ran.member.as_deref(), Some("member"));
    assert_eq!(call.dials, 1, "the walk's dial is the unit's");
    assert_eq!(
        call.endings,
        [Ending::End],
        "the unit is booked once, ended"
    );
    assert_eq!(
        statuses(&ran.client),
        ANSWER,
        "one response, before the walk"
    );
    assert_eq!(
        ran.after_answer, None,
        "the outcome is the walk's: completed"
    );
    assert_eq!(
        call.log[..3],
        [
            (FROM_CORE, 3, P_RENDEZVOUS),
            (FROM_CORE, 0, P_TIMER),
            (FROM_UPSTREAM, 0, P_HEAD)
        ]
    );
    assert_eq!(
        call.log.last(),
        Some(&(FROM_CORE, 3, P_ERROR)),
        "the session stayed held after the walk until the bridge ended"
    );
}

/// 3b. REALTIME-CUT: a wake time the plane states in an answer of its walk's reply (a placed call asks its
/// checkpoint wake as it accepts the provider's answer, REALTIME-M1) is the held session's, as one stated in any
/// other answer is: the held session after the walk is handed P_TIMER when it passes, so the call's running
/// usage is stated and judged while the call lasts. Dropped, the call states nothing more until it ends and a
/// hard budget its duration dries never cuts it.
#[test]
fn answer_first_a_wake_time_stated_on_the_walks_reply_reaches_the_held_session() {
    use busbar_plugin_sdk::plane::P_HEAD;
    // The P_TIMER answers FORWARD; the answer to the reply's head asks for a wake now.
    let call = place(Placed::new(answered_first(vec![
        vec![It::Forward],
        vec![It::WakeAt(0)],
    ])));
    let ran = call.ran.expect("the call walks");
    assert_eq!(
        call.sent,
        [(0, "/calls".to_owned())],
        "the member is called"
    );
    assert_eq!(ran.member.as_deref(), Some("member"));
    let walked = call
        .log
        .iter()
        .position(|piece| *piece == (FROM_UPSTREAM, 0, P_HEAD))
        .expect("the reply reached the plane");
    assert!(
        call.log[walked..].contains(&(FROM_CORE, 0, P_TIMER)),
        "the wake the walk's reply answer asked for never reached the held session: {:?}",
        call.log
    );
}

/// 4a. The client response is complete: a to-client record after the late FORWARD is FAULT, beside it (nothing
/// is walked) or in an answer of its walk (the walk ran; the record never reaches the client).
#[test]
fn answer_first_a_to_client_record_after_the_response_is_a_fault() {
    let call = place(Placed::new(answered_first(vec![vec![
        It::Forward,
        It::Respond(200),
    ]])));
    assert!(
        faulted(&call, Violation::AfterEnd),
        "beside: {:?}",
        call.ran.as_ref().err()
    );
    assert!(call.sent.is_empty(), "nothing is walked");

    let call = place(Placed::new(answered_first(vec![
        vec![It::Forward],
        vec![It::Respond(200), It::Body(b"second"), It::End],
    ])));
    assert!(
        faulted(&call, Violation::AfterEnd),
        "in the walk: {:?}",
        call.ran.as_ref().err()
    );
    assert_eq!(call.sent, [(0, "/calls".to_owned())], "the walk ran");
    assert_eq!(call.endings, [Ending::Failed]);
}

/// 4b. R2, the inert window: before a walk admitted a member, an EX_MSG the plane states toward the accepted
/// rendezvous exchange is FAULT and nothing reaches the far end.
#[test]
fn answer_first_an_ex_msg_toward_the_held_exchange_before_admission_is_a_fault() {
    use busbar_plugin_sdk::plane::MSG_BINARY;
    let call = place(Placed::new(answered_first(vec![vec![It::ExMsg(
        3, MSG_BINARY, b"frame",
    )]])));
    assert!(
        faulted(&call, Violation::BadRecords),
        "{:?}",
        call.ran.as_ref().err()
    );
    assert!(call.sent.is_empty());
}

/// 4c. R2, the inert window: before a walk admitted a member, the core-written stream head of the accepted
/// exchange reaches the plane, the caller's payload does not (dropped and counted).
#[test]
fn answer_first_a_caller_payload_in_the_inert_window_is_not_delivered() {
    use busbar_plugin_sdk::plane::{FROM_CLIENT, P_BINARY, P_FIN, P_HEAD, P_RENDEZVOUS};
    let plane = plane(
        vec![It::Rendezvous],
        vec![
            vec![It::Respond(201), It::Body(b"local-answer"), It::End],
            // The stream head.
            vec![],
            // The leg closed.
            vec![It::Finish],
        ],
    );
    let mut placed = Placed::new(plane);
    placed.leg = Some(vec![
        ChannelMsg::Piece {
            from: FROM_CLIENT,
            flags: P_HEAD,
            bytes: b"stream head".to_vec().into(),
        },
        ChannelMsg::Piece {
            from: FROM_CLIENT,
            flags: P_BINARY | P_FIN,
            bytes: b"caller audio".to_vec().into(),
        },
        ChannelMsg::Ended,
    ]);
    let call = place(placed);
    let ran = call.ran.expect("the session ends with the leg");
    assert_eq!(
        call.log,
        [
            (FROM_CORE, 3, P_RENDEZVOUS),
            (FROM_CLIENT, 3, P_HEAD),
            (FROM_CORE, 3, P_ERROR)
        ],
        "the head reached the plane, the payload did not"
    );
    assert_eq!(ran.inert_dropped, 1, "the payload was counted");
    assert!(call.sent.is_empty());
}

/// 5. R4, money before the answer: an accept on a session that has not forwarded is judged on the unit's money
///    now, as the hold commit judges it. A dried hard budget: the session is refused R_BUDGET (the caller is answered
///    the budget refusal), no media session is accepted, no port is bound and the plane is handed nothing. A funded
///    unit's accept goes on.
#[test]
fn answer_first_an_accept_on_a_dried_budget_is_refused_before_any_port() {
    use crate::plane_driver::port_session::Task;
    for dry in [true, false] {
        let plane = plane(vec![It::Rendezvous], vec![vec![]]);
        let store = CallStore {
            leg: Mutex::new(Some(CallLeg {
                pieces: VecDeque::new(),
                called: Arc::default(),
                dropped: Arc::default(),
            })),
            accepts: AtomicUsize::new(0),
        };
        let resolver = Resolver::new(&store, Some([1; 32])).with_principal("alice", b"");
        let money = HoldMoney::default();
        money.dry.store(dry, Ordering::SeqCst);
        let resolved = finish(async {
            let (mut task, first) = Task::begin(&plane, &req(), b"{}", &money).unwrap();
            let mut answers = Vec::new();
            let resolved = task.resolve(first, &mut answers, &resolver, &money).await;
            (resolved, task.held.len())
        });
        let accepts = store.accepts.load(Ordering::SeqCst);
        if dry {
            assert!(
                matches!(
                    resolved.0,
                    Err(SessionError::CoreRefused(
                        busbar_plugin_sdk::fail::refused::R_BUDGET
                    ))
                ),
                "{:?}",
                resolved.0
            );
            assert_eq!(accepts, 0, "no media session, no port");
            assert_eq!(resolved.1, 0);
            assert!(
                plane.log.lock().unwrap().is_empty(),
                "the plane is handed nothing"
            );
        } else {
            assert!(resolved.0.is_ok());
            assert_eq!((accepts, resolved.1), (1, 1), "a funded accept goes on");
        }
        assert!(
            money.live.load(Ordering::SeqCst),
            "the accept is the hold: the unit is a live session's from it"
        );
    }
}

/// The money of a unit whose hard budget allows `limit` units of stated usage. Like the hold commit's and the
/// accept's judgement (R4), it judges only what the session has stated (its USAGE): an accept with none stated
/// passes; once the unit is a live session's, the running checkpoint whose stated usage crosses the limit cuts it.
struct StatedMoney {
    limit: u64,
    live: std::sync::atomic::AtomicBool,
    cut: std::sync::atomic::AtomicBool,
    /// Whether the unit was a live session's at each judgement, and whether the judgement cut it.
    judged: Mutex<Vec<(bool, bool)>>,
}

impl StatedMoney {
    fn new(limit: u64) -> Self {
        Self {
            limit,
            live: std::sync::atomic::AtomicBool::new(false),
            cut: std::sync::atomic::AtomicBool::new(false),
            judged: Mutex::new(Vec::new()),
        }
    }
}

impl Effects for StatedMoney {
    fn emit(&self, _: u64, _: &[u8]) {}

    fn observed_usage(&self, usage: &SessionUsage) {
        let stated: u64 = usage.last().iter().map(|report| report.amount).sum();
        let live = self.live.load(Ordering::SeqCst);
        let cuts = live && stated > self.limit;
        if cuts {
            self.cut.store(true, Ordering::SeqCst);
        }
        self.judged.lock().unwrap().push((live, cuts));
    }

    fn budget_cut(&self) -> bool {
        self.cut.load(Ordering::SeqCst)
    }

    fn session_live(&self) {
        self.live.store(true, Ordering::SeqCst);
    }
}

/// 5b. R4 judges stated usage only, so at RV_ACCEPT (nothing stated yet) it passes. That is acceptable only because
/// the accept marks the session live and the hard budget then cuts it at its next checkpoint: the first USAGE the
/// held session states that crosses the budget cuts it there (P_ENDING END_BUDGET_EXHAUSTED once, its bridge let
/// go, refused R_BUDGET), before any further delivery and with nothing walked.
#[test]
fn answer_first_an_accept_with_no_usage_passes_and_the_first_crossing_usage_cuts_the_held_session()
{
    use busbar_plugin_sdk::plane::{END_BUDGET_EXHAUSTED, P_ENDING, P_RENDEZVOUS};
    let mut plane = answered_first(vec![
        // The P_TIMER: the session states usage over the budget, and asks for another wake.
        vec![It::Usage("seconds", 100), It::WakeAt(0)],
    ]);
    plane.classes = &["seconds"];
    plane.ending = true;
    let money = StatedMoney::new(10_000_000);
    let call = place_on(Placed::new(plane), &money);
    assert_eq!(call.accepts, 1, "the accept with no usage stated passed");
    let judged = money.judged.lock().unwrap().clone();
    assert_eq!(
        judged.first(),
        Some(&(true, false)),
        "the accept marked the unit live and its judgement (nothing stated) passed"
    );
    assert!(
        matches!(
            call.ran,
            Err(SessionError::CoreRefused(
                busbar_plugin_sdk::fail::refused::R_BUDGET
            ))
        ),
        "the held session is cut R_BUDGET: {:?}",
        call.ran.as_ref().err()
    );
    assert_eq!(
        call.log,
        [
            (FROM_CORE, 3, P_RENDEZVOUS),
            (FROM_CORE, 0, P_TIMER),
            (FROM_CORE, 0, P_ENDING)
        ],
        "cut at the checkpoint of the delivery that stated the crossing usage; its next wake never comes"
    );
    assert_eq!(
        call.endings_told,
        [ending_bytes(END_BUDGET_EXHAUSTED)],
        "told once, why"
    );
    assert!(call.bridge_dropped, "the bridge was let go");
    assert!(
        !call
            .log
            .iter()
            .any(|piece| piece.1 == 3 && piece.2 == P_ERROR),
        "the bridge was closed by core, not waited on"
    );
    assert!(call.sent.is_empty(), "nothing was walked");
}

/// 6. R3: no FORWARD within FORWARD_WINDOW of the response's END: core ends the session itself, its bridge
///    closed, the plane told why once (P_ENDING END_DEADLINE); nothing walked, nothing billed, and the unit's
///    outcome says so (failed, timed out) beside the answer the client has.
#[test]
fn answer_first_no_forward_within_the_window_ends_the_session() {
    use busbar_plugin_sdk::plane::{END_DEADLINE, P_ENDING, P_RENDEZVOUS};
    let mut plane = plane(
        vec![It::Rendezvous],
        vec![vec![It::Respond(201), It::Body(b"local-answer"), It::End]],
    );
    plane.ending = true;
    let mut placed = Placed::new(plane);
    placed.paused = true;
    let call = place(placed);
    let ran = call.ran.expect("core ends the session in-session");
    assert_eq!(
        call.log,
        [(FROM_CORE, 3, P_RENDEZVOUS), (FROM_CORE, 0, P_ENDING)]
    );
    assert_eq!(call.endings_told, [ending_bytes(END_DEADLINE)]);
    assert!(call.sent.is_empty(), "nothing walked");
    assert!(ran.usage.is_empty(), "nothing billed");
    assert_eq!(
        ran.after_answer,
        Some(crate::plane_driver::timing::Reason::Failed(
            busbar_plugin_sdk::fail::failed::F_TIMEOUT
        ))
    );
    assert_eq!(statuses(&ran.client), ANSWER);
    assert_eq!(call.endings, [Ending::End]);
}

/// FORWARD_WINDOW is 15 s: a session that answered first and states no FORWARD is ended by core
/// (P_ENDING END_DEADLINE, failed timed out) after it has waited 15 s on the paused clock, never
/// before, and within the next second, long before its other bound (HELD_MAX, an hour).
#[test]
fn forward_window_holds_at_its_boundary() {
    use busbar_plugin_sdk::plane::{END_DEADLINE, P_ENDING, P_RENDEZVOUS};
    assert_eq!(super::FORWARD_WINDOW, Duration::from_secs(15));
    let mut plane = plane(
        vec![It::Rendezvous],
        vec![vec![It::Respond(201), It::Body(b"local-answer"), It::End]],
    );
    plane.ending = true;
    let mut placed = Placed::new(plane);
    placed.paused = true;
    let call = place(placed);
    let ran = call.ran.expect("core ends the session in-session");
    assert_eq!(
        call.log,
        [(FROM_CORE, 3, P_RENDEZVOUS), (FROM_CORE, 0, P_ENDING)]
    );
    assert_eq!(call.endings_told, [ending_bytes(END_DEADLINE)]);
    assert_eq!(
        ran.after_answer,
        Some(crate::plane_driver::timing::Reason::Failed(
            busbar_plugin_sdk::fail::failed::F_TIMEOUT
        ))
    );
    assert!(
        call.held_for >= Duration::from_secs(15),
        "the session was not ended before its 15 s window: {:?}",
        call.held_for
    );
    assert!(
        call.held_for < Duration::from_secs(16),
        "the session was ended at its 15 s window: {:?}",
        call.held_for
    );
}

/// 7. R5/R6: a walk after the response that serves no member ends the session in-session: the bridges closed,
///    P_ENDING with the reason told once (no P_EXHAUSTED, no refusal rendered, no second response), nothing billed,
///    and the unit's outcome is that refusal beside the delivered answer. The cause is audited: one
///    `media_session_walk_failed` row on the unit's books naming the route and `cause`.
fn walk_failure_after_the_response(
    walk: Walkers,
    body: &'static [u8],
    reason: u32,
    code: u32,
    cause: &str,
) {
    use busbar_plugin_sdk::plane::{P_ENDING, P_EXHAUSTED};
    let mut plane = answered_first(vec![vec![It::Forward]]);
    plane.ending = true;
    let mut placed = Placed::new(plane);
    placed.walk = walk;
    placed.body = body;
    let call = place(placed);
    let ran = call.ran.as_ref().expect("the session ends in-session");
    assert_eq!(call.log.last(), Some(&(FROM_CORE, 0, P_ENDING)));
    assert_eq!(call.endings_told, [ending_bytes(reason)], "told once, why");
    assert!(
        !call.log.iter().any(|piece| piece.2 & P_EXHAUSTED != 0),
        "no P_EXHAUSTED"
    );
    assert!(
        !call
            .log
            .iter()
            .any(|piece| piece.1 == 3 && piece.2 == P_ERROR),
        "the bridge was closed by core, not waited on"
    );
    assert_eq!(statuses(&ran.client), ANSWER, "no second response");
    assert!(ran.usage.is_empty(), "nothing billed");
    assert_eq!(
        ran.after_answer,
        Some(crate::plane_driver::timing::Reason::Refused(code))
    );
    assert_eq!(call.endings, [Ending::End]);
    assert_eq!(walk_failed(&call), [format!("route=0 cause={cause}")]);
}

/// The resources of the `media_session_walk_failed` rows the call wrote.
fn walk_failed(call: &Call) -> Vec<String> {
    call.audits
        .iter()
        .filter_map(|row| row.strip_prefix("media_session_walk_failed "))
        .map(str::to_owned)
        .collect()
}

/// 7, no candidate.
#[test]
fn answer_first_a_walk_with_no_candidate_after_the_response_ends_in_session() {
    use busbar_plugin_sdk::plane::END_POLICY_BLOCKED;
    walk_failure_after_the_response(
        picks(&[]),
        b"far-answer",
        END_POLICY_BLOCKED,
        busbar_plugin_sdk::fail::refused::R_NO_ROUTE,
        "no_candidate",
    );
}

/// 7, the member refused (its send fails; no other member).
#[test]
fn answer_first_a_refused_member_after_the_response_ends_in_session() {
    use busbar_plugin_sdk::plane::END_POLICY_BLOCKED;
    walk_failure_after_the_response(
        picks(&["member"]),
        REFUSED,
        END_POLICY_BLOCKED,
        busbar_plugin_sdk::fail::refused::R_NO_ROUTE,
        "member_refused",
    );
}

/// 7, the money refused (the walk's own judgement: the budget).
#[test]
fn answer_first_money_refused_after_the_response_ends_in_session() {
    use busbar_plugin_sdk::plane::END_BUDGET_EXHAUSTED;
    let code = busbar_plugin_sdk::fail::refused::R_BUDGET;
    walk_failure_after_the_response(
        Walkers::Refusing(code),
        b"far-answer",
        END_BUDGET_EXHAUSTED,
        code,
        "money_refused",
    );
}

/// A unit whose output gate allows the first window it is asked to screen (the caller's answer) and refuses every
/// later one (what the walk's member answered).
#[derive(Default)]
struct GateAfterAnswer {
    screened: AtomicUsize,
}

impl Effects for GateAfterAnswer {
    fn emit(&self, _: u64, _: &[u8]) {}

    fn screens_output(&self) -> bool {
        true
    }

    fn screen_output<'s>(
        &'s self,
        _: Option<(Arc<str>, busbar_contract::secure::SecureVec)>,
    ) -> BoxFut<'s, Result<(), SessionError>> {
        let later = self.screened.fetch_add(1, Ordering::SeqCst) > 0;
        Box::pin(std::future::ready(if later {
            Err(SessionError::HookRefused(crate::refusal::ClientRefusal {
                status: 403,
                code: busbar_plugin_sdk::fail::refused::R_POLICY,
                text: "blocked".into(),
            }))
        } else {
            Ok(())
        }))
    }
}

/// 7, the output gate refused what the member answered: the session ends in-session, policy blocked, the cause
/// audited once (`media_session_walk_failed` with `output_gate`).
#[test]
fn answer_first_an_output_gate_refusal_after_the_response_ends_in_session_and_is_audited() {
    use busbar_plugin_sdk::plane::{END_POLICY_BLOCKED, P_ENDING};
    let mut plane = answered_first(vec![vec![It::Forward]]);
    plane.ending = true;
    let gate = GateAfterAnswer::default();
    let call = place_on(Placed::new(plane), &gate);
    let ran = call.ran.as_ref().expect("the session ends in-session");
    assert_eq!(
        call.sent,
        [(0, "/calls".to_owned())],
        "the member was called"
    );
    assert_eq!(call.log.last(), Some(&(FROM_CORE, 0, P_ENDING)));
    assert_eq!(call.endings_told, [ending_bytes(END_POLICY_BLOCKED)]);
    assert_eq!(statuses(&ran.client), ANSWER, "no second response");
    assert_eq!(
        ran.after_answer,
        Some(crate::plane_driver::timing::Reason::Refused(
            busbar_plugin_sdk::fail::refused::R_POLICY
        ))
    );
    assert_eq!(walk_failed(&call), ["route=0 cause=output_gate"]);
}

/// 8. On a held rendezvous after the response, the rest of the deferred-FORWARD rule stands: a second FORWARD,
///    a FORWARD beside an intent, and a FORWARD in a FROM_CLIENT answer are FAULT, and nothing is walked.
#[test]
fn answer_first_a_second_forward_a_forward_beside_an_intent_and_a_client_forward_stay_faults() {
    use busbar_plugin_sdk::plane::{FROM_CLIENT, P_HEAD};
    let call = place(Placed::new(answered_first(vec![vec![
        It::Forward,
        It::Forward,
    ]])));
    assert!(
        faulted(&call, Violation::SecondForward),
        "{:?}",
        call.ran.as_ref().err()
    );
    assert!(call.sent.is_empty());

    let call = place(Placed::new(answered_first(vec![vec![
        It::Forward,
        It::Channel,
    ]])));
    assert!(
        faulted(&call, Violation::ForwardBesideIntent),
        "{:?}",
        call.ran.as_ref().err()
    );
    assert!(call.sent.is_empty());

    // Ruling XD-REC259 (a), c1: the one WORK_OPEN a FORWARD may carry rides only a FORWARD before the response.
    let call = place(Placed::new(answered_first(vec![vec![
        It::Forward,
        It::WorkOpen,
    ]])));
    assert!(
        faulted(&call, Violation::ForwardBesideIntent),
        "{:?}",
        call.ran.as_ref().err()
    );
    assert!(call.sent.is_empty());

    let plane = plane(
        vec![It::Rendezvous],
        vec![
            vec![It::Respond(201), It::Body(b"local-answer"), It::End],
            vec![It::Forward],
        ],
    );
    let mut placed = Placed::new(plane);
    placed.leg = Some(vec![ChannelMsg::Piece {
        from: FROM_CLIENT,
        flags: P_HEAD,
        bytes: b"stream head".to_vec().into(),
    }]);
    let call = place(placed);
    assert!(
        faulted(
            &call,
            Violation::ForwardOutOfPlace(crate::plane_driver::port_session::Origin::Piece(
                FROM_CLIENT
            ))
        ),
        "{:?}",
        call.ran.as_ref().err()
    );
    assert!(call.sent.is_empty());
}
