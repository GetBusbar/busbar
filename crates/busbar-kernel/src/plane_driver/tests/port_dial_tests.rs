// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! IF §12.13 round 27: the datagram leg an attempt's exchange opens on CARRIER_DATAGRAM. Core dials it through
//! the media rendezvous with the opening its PAIR* states (`mirror` = the accepted client exchange: that caller
//! leg's lines), delivers `piece(FROM_CORE, exchange, P_RENDEZVOUS)` with the local offer and holds the dialled
//! bridge under the exchange, so the plane's later RV_REMOTE reaches it. Every refusal of the resolver is
//! P_RV_FAILED and nothing is dialled; an answer its route's media rule refuses (row k1's session gate) drops
//! the session before the resolver, and nothing is dialled either. The datagram exchange is never a far-end request. The plane is scripted, the walk and the far end
//! are fakes, and the carrier under a real [`Rendezvous`] is a fake datagram carrier.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use busbar_plugin_sdk::fail::failed::F_UNAVAILABLE;
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::plane::{
    RefusalRec, CARRIER_DATAGRAM, CARRIER_DEFAULT, FROM_CORE, FROM_UPSTREAM, MS_MIRROR_ONLY,
    MS_REMOTE, P_END, P_RENDEZVOUS, P_RV_FAILED, RV_ACCEPT, RV_REMOTE,
};
use busbar_plugin_sdk::records::Records;
use busbar_ports::plane::{PlaneIn, PlaneOut, TargetIn};
use busbar_ports::PortError;

use super::{
    Attempted, Candidate, Failure, Members, SendFailed, UpOpen, UpReply, UpSend, Wants, Whole,
};
use crate::media::{Carried, DatagramCarrier, DatagramLeg, Lines, Rendezvous};
use crate::plane_driver::port_channels::Held;
use crate::plane_driver::port_intents::{dial_on, IntentHost, Looked, RendezvousAnswer, Resolver};
use crate::plane_driver::port_services::MediaHeld;
use crate::plane_driver::port_session::{
    finish, Calls, ClientSink, Effects, MediaRule, SessionError, Task, ToClient, UpExchange,
};
use crate::plane_driver::port_upstream::tests::NoAudits;
use crate::plugin_records::{CommitOp, CommitOutcome, RecordsDenied, Scope};

/// What the fake carrier was asked: each dial's (route, opening), and each answer a dialled leg took.
#[derive(Default)]
struct Log {
    dials: Vec<(u32, Vec<u8>)>,
    answers: Vec<String>,
}

type Shared = Arc<Mutex<Log>>;

/// A datagram leg: its lines settle at once; a dialled leg answers with the lines it was dialled with.
struct Leg {
    log: Shared,
    lines: Lines,
}

impl DatagramLeg for Leg {
    fn settled(&self) -> BoxFut<'_, Result<Lines, RecordsDenied>> {
        Box::pin(std::future::ready(Ok(self.lines.clone())))
    }
    fn answer<'a>(&'a self, description: &'a str) -> BoxFut<'a, Result<Lines, RecordsDenied>> {
        self.log.lock().unwrap().answers.push(description.into());
        Box::pin(std::future::ready(Ok(self.lines.clone())))
    }
    fn close(&self) {}
}

/// The fake connector carrier: an accepted caller leg carries `caller`'s lines.
struct Carrier {
    log: Shared,
    caller: Lines,
}

impl DatagramCarrier for Carrier {
    fn accept<'a>(
        &'a self,
        _route: u32,
        _offer: &'a str,
    ) -> BoxFut<'a, Result<Carried, RecordsDenied>> {
        let leg = Leg {
            log: Arc::clone(&self.log),
            lines: self.caller.clone(),
        };
        Box::pin(std::future::ready(Ok((
            "caller-answer".into(),
            Box::new(leg) as Box<dyn DatagramLeg>,
        ))))
    }
    fn dial<'a>(
        &'a self,
        route: u32,
        opening: &'a [u8],
    ) -> BoxFut<'a, Result<Carried, RecordsDenied>> {
        self.log
            .lock()
            .unwrap()
            .dials
            .push((route, opening.to_vec()));
        let carried = Lines::read(opening).map(|lines| {
            let leg = Leg {
                log: Arc::clone(&self.log),
                lines,
            };
            (
                Box::<str>::from("local-offer"),
                Box::new(leg) as Box<dyn DatagramLeg>,
            )
        });
        Box::pin(std::future::ready(carried))
    }
}

/// The caller's leg: one audio line and one channel.
fn caller_lines() -> Lines {
    Lines {
        media: vec!["audio".into()],
        channels: vec!["events".into()],
    }
}

/// The intent host: accepts on `accept`, dials through [`dial_on`] on `dial` (`None` = no media service), and
/// reports the route's D_ROUTE_MEDIA flags as `declared` (`None` = the route declares none).
struct MediaHost {
    accept: Arc<Rendezvous<dyn DatagramCarrier>>,
    dial: Option<Arc<Rendezvous<dyn DatagramCarrier>>>,
    declared: Option<u32>,
    /// A dial the media service holds and never completes (ADMITTED-UNIT c4); `None` = every dial goes through
    /// `dial`.
    held_dial: Option<HeldDial>,
}

impl IntentHost for MediaHost {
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

    // Row k1's declaration read (the resolver's dial re-check, `recheck_media_dial`, asks it).
    fn route_media(&self, _route: u32) -> Option<busbar_ports::plane::RouteMedia> {
        self.declared
            .map(|flags| busbar_ports::plane::RouteMedia { accepts: 1, flags })
    }

    fn rendezvous_accept<'a>(
        &'a self,
        route: u32,
        offer: &'a str,
    ) -> BoxFut<'a, Result<RendezvousAnswer, RecordsDenied>> {
        Box::pin(async move {
            let (local, bridge) = self.accept.accept(route, offer).await?;
            Ok((local, Box::new(MediaHeld::new(bridge)) as Box<dyn Held>))
        })
    }

    fn rendezvous_dial<'a>(
        &'a self,
        route: u32,
        opening: &'a [u8],
    ) -> BoxFut<'a, Result<RendezvousAnswer, RecordsDenied>> {
        if let Some(held) = &self.held_dial {
            held.asked.store(true, Ordering::SeqCst);
            let cut = held.cut.clone();
            let flag = DropFlag(Arc::clone(&held.dropped));
            return Box::pin(async move {
                let _flag = flag;
                // The request is cut (its client gone, its key revoked, a drain) while the carrier holds the
                // dial; the carrier never answers it (only its own timeout would end it).
                cut.cancel();
                std::future::pending::<Result<RendezvousAnswer, RecordsDenied>>().await
            });
        }
        dial_on(self.dial.as_deref(), route, opening)
    }
}

/// A host over one fake carrier (its log), on a route that declares `declared`; `media` = whether the dial has a
/// media service.
fn host(declared: Option<u32>, media: bool) -> (MediaHost, Shared) {
    let log = Shared::default();
    let carrier = Carrier {
        log: Arc::clone(&log),
        caller: caller_lines(),
    };
    let rendezvous: Arc<Rendezvous<dyn DatagramCarrier>> = Arc::new(Rendezvous::new(carrier));
    let host = MediaHost {
        accept: Arc::clone(&rendezvous),
        dial: media.then_some(rendezvous),
        declared,
        held_dial: None,
    };
    (host, log)
}

#[derive(Clone)]
enum It {
    Respond(u16),
    End,
    Forward,
    UpCarrier(u32),
    UpNew(u32),
    UpMethod(&'static str),
    UpPath(&'static str),
    UpBody(&'static [u8]),
    UpEnd,
    Pair(&'static str, &'static [u8]),
    Rendezvous(u32, u32, &'static str),
}

fn play(items: &[It], sink: &mut dyn FnMut(PlaneOut<'_>)) {
    for it in items {
        sink(match it {
            It::Respond(status) => PlaneOut::Respond { status: *status },
            It::End => PlaneOut::End,
            It::Forward => PlaneOut::Forward { stream: false },
            It::UpCarrier(carrier) => PlaneOut::UpCarrier {
                carrier: *carrier,
                outbound: 0,
            },
            It::UpNew(exchange) => PlaneOut::UpNew {
                exchange: *exchange,
                carrier: CARRIER_DEFAULT,
                outbound: 0,
            },
            It::UpMethod(m) => PlaneOut::UpMethod(m),
            It::UpPath(p) => PlaneOut::UpPath(p),
            It::UpBody(b) => PlaneOut::UpBody(b),
            It::UpEnd => PlaneOut::UpEnd,
            It::Pair(n, v) => PlaneOut::Header(n, v),
            It::Rendezvous(exchange, flags, description) => PlaneOut::Rendezvous {
                exchange: *exchange,
                flags: *flags,
                description,
            },
        });
    }
}

/// The pieces the plane was handed: (from, exchange, flags, bytes).
type PieceLog = Mutex<Vec<(u32, u32, u32, Vec<u8>)>>;

#[derive(Default)]
struct Plane {
    request: Vec<It>,
    /// What the plane's route says of media sessions (row k1's session gate, `Calls::route_media`).
    media: MediaRule,
    upstream: Mutex<VecDeque<Vec<It>>>,
    pieces: Mutex<VecDeque<Vec<It>>>,
    piece_log: PieceLog,
}

fn nope() -> PortError {
    PortError::Refused {
        code: 1,
        text: "no".into(),
        error: None,
    }
}

impl Calls for Plane {
    type Session = ();

    fn route_media(&self, _: u32) -> MediaRule {
        self.media
    }

    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        play(&self.request, sink);
        Ok(())
    }

    fn piece(
        &self,
        _: &mut (),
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
        _: &mut (),
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Ok(())
    }

    fn end(&self, _: (), _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        Ok(())
    }

    fn probe(&self, _: &TargetIn<'_>, _: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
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
        _: &mut (),
        _: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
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
        route: 7,
        flags: 0,
        auth: 1,
        method: "POST",
        path: "/calls",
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
        params: Vec::new(),
    }
}

#[derive(Default)]
struct Walk {
    queue: VecDeque<Candidate>,
    served: Vec<String>,
    failed: Vec<String>,
}

impl Members for Walk {
    async fn next(&mut self, _: &Wants) -> Option<Candidate> {
        self.queue.pop_front()
    }
    fn declined(&mut self, _: &Candidate) {}
    fn failed(&mut self, c: &Candidate, _: &Failure) {
        self.failed.push(c.upstream.to_string());
    }
    fn served(&mut self, c: &Candidate) {
        self.served.push(c.upstream.to_string());
    }
}

/// The far end: every exchange it was asked to send, as (exchange id, carrier, method, path).
#[derive(Default)]
struct Far {
    replies: VecDeque<UpReply>,
    sent: Vec<(u32, u32, String, String)>,
}

impl UpSend for Far {
    type Rest<'a> = Whole;

    async fn open<'a>(
        &'a mut self,
        _: &'a Candidate,
        ex: UpExchange,
    ) -> Result<UpOpen<Whole>, SendFailed> {
        self.sent.push((
            ex.id,
            ex.carrier,
            ex.method.as_deref().unwrap_or_default().to_string(),
            ex.path.as_deref().unwrap_or_default().to_string(),
        ));
        self.replies
            .pop_front()
            .map(UpReply::opened)
            .ok_or(SendFailed)
    }

    async fn follow<'a>(
        &'a mut self,
        member: &'a Candidate,
        ex: UpExchange,
    ) -> Result<UpOpen<Whole>, SendFailed> {
        self.open(member, ex).await
    }
}

/// The far end's answer to the call that carried the local offer.
fn far_answer() -> Far {
    Far {
        replies: VecDeque::from([UpReply {
            status: 201,
            headers: Vec::new(),
            body: b"far-answer".to_vec(),
        }]),
        sent: Vec::new(),
    }
}

/// The session's request answer (`request`), resolved, then its walk to member `a`: the attempt's exchange 0 is
/// the datagram leg the `upstream` answer (`leg`) states. Returns how the walk ended and the session's task.
fn walked<'p>(
    plane: &'p Plane,
    host: &MediaHost,
    leg: Vec<It>,
    far: &mut Far,
) -> (Result<Attempted, SessionError>, Task<'p, Plane>) {
    *plane.upstream.lock().unwrap() = VecDeque::from([leg]);
    // A verified caller: only one ever causes a media session, an accept or a dial (D-ANON-MINT-NO-DIAL).
    let resolver = Resolver::new(host, None)
        .with_route(7)
        .with_principal("alice", b"");
    let (mut task, first) = Task::begin(plane, &req(), b"", &Quiet).unwrap();
    finish(task.resolve(first, &mut Vec::new(), &resolver, &Quiet)).unwrap();
    let mut members = Walk {
        queue: VecDeque::from([candidate("a")]),
        ..Walk::default()
    };
    let out = finish(super::run_attempts(
        &mut task,
        &Wants::default(),
        "chat",
        "m",
        &mut members,
        far,
        &resolver,
        &Quiet,
        &NoAudits,
    ));
    (out, task)
}

/// The session gate's declaration of the call route (D_ROUTE_MEDIA): one accept, its mirrored remote leg.
fn call_route() -> MediaRule {
    MediaRule::Declared(busbar_ports::plane::RouteMedia {
        accepts: 1,
        flags: MS_REMOTE | MS_MIRROR_ONLY,
    })
}

/// The mirror leg of a placed call: the caller's offer accepted as client exchange 1, the FORWARD, and the
/// plane's answers to the dial's P_RENDEZVOUS (a call carrying the offer, exchange 1) and to that call's reply
/// (RV_REMOTE on exchange 0 at its END).
fn placed_call() -> Plane {
    Plane {
        request: vec![It::Rendezvous(1, RV_ACCEPT, "caller-offer")],
        media: call_route(),
        pieces: Mutex::new(VecDeque::from([
            // P_RENDEZVOUS on client exchange 1: the caller's answer is held; the call is forwarded.
            vec![It::Forward],
            // P_RENDEZVOUS on exchange 0: the local offer, placed as the call.
            vec![
                It::UpNew(1),
                It::UpMethod("POST"),
                It::UpPath("/v1/calls"),
                It::UpBody(b"local-offer"),
                It::UpEnd,
            ],
            // The call's reply: P_HEAD, P_BODY, then at P_END the far end's answer goes to the dialled leg.
            vec![],
            vec![],
            vec![
                It::Rendezvous(0, RV_REMOTE, "far-answer"),
                It::Respond(201),
                It::End,
            ],
        ])),
        ..Plane::default()
    }
}

fn mirror_leg() -> Vec<It> {
    vec![It::UpCarrier(CARRIER_DATAGRAM), It::Pair("mirror", b"1")]
}

fn shape(plane: &Plane) -> Vec<(u32, u32, u32)> {
    plane
        .piece_log
        .lock()
        .unwrap()
        .iter()
        .map(|p| (p.0, p.1, p.2))
        .collect()
}

fn piece_on(plane: &Plane, from: u32, exchange: u32) -> (u32, Vec<u8>) {
    let log = plane.piece_log.lock().unwrap();
    let piece = log
        .iter()
        .find(|p| p.0 == from && p.1 == exchange)
        .expect("a piece on that exchange");
    (piece.2, piece.3.clone())
}

fn refusal(bytes: &[u8]) -> (u32, u32, String) {
    let rec = Records::new(bytes).next().unwrap().unwrap();
    assert_eq!(rec.tag, busbar_plugin_sdk::plane::tag::REFUSAL);
    let (head, text) = rec.pod_tail::<RefusalRec>().unwrap();
    (
        head.status,
        head.code,
        String::from_utf8(text.to_vec()).unwrap(),
    )
}

#[test]
fn a_mirrored_leg_is_dialled_with_exactly_the_callers_opening_and_its_local_offer_is_p_rendezvous()
{
    let plane = placed_call();
    let (host, log) = host(Some(MS_REMOTE | MS_MIRROR_ONLY), true);
    let mut far = far_answer();
    let (out, task) = walked(&plane, &host, mirror_leg(), &mut far);
    assert!(matches!(out, Ok(Attempted::Served { .. })));
    let opening = caller_lines().write().unwrap().to_vec();
    assert_eq!(
        log.lock().unwrap().dials,
        vec![(7, opening)],
        "one dial on the request's route, with the caller leg's lines mirrored"
    );
    assert_eq!(
        piece_on(&plane, FROM_CORE, 0),
        (P_RENDEZVOUS, b"local-offer".to_vec())
    );
    assert_eq!(
        far.sent,
        vec![(1, CARRIER_DEFAULT, "POST".into(), "/v1/calls".into())],
        "the datagram exchange is never a far-end request: only the call that carries its offer is sent"
    );
    assert!(
        task.held.contains_key(&0),
        "the dialled bridge is held under its exchange"
    );
    assert!(task.held.contains_key(&1), "the accepted bridge stays held");
}

#[test]
fn the_far_ends_answer_on_the_dialled_exchange_reaches_the_dialled_bridge() {
    let plane = placed_call();
    let (host, log) = host(Some(MS_REMOTE | MS_MIRROR_ONLY), true);
    let mut far = far_answer();
    let (out, _task) = walked(&plane, &host, mirror_leg(), &mut far);
    assert!(matches!(out, Ok(Attempted::Served { .. })));
    assert_eq!(log.lock().unwrap().answers, vec!["far-answer".to_string()]);
    assert!(
        !shape(&plane).iter().any(|piece| piece.2 == P_RV_FAILED),
        "a mirrored answer is not refused"
    );
    assert_eq!(shape(&plane).last(), Some(&(FROM_UPSTREAM, 1, P_END)));
}

/// A plane that answers the dial's outcome with an error response and sends nothing.
fn refused_call(request: Vec<It>) -> Plane {
    Plane {
        request,
        media: call_route(),
        pieces: Mutex::new(VecDeque::from([vec![], vec![It::Respond(502), It::End]])),
        ..Plane::default()
    }
}

/// No RV_ACCEPT: client exchange 1 holds nothing, so a leg mirroring it mirrors no accepted offer. Row k1's
/// session gate (`Once::media`) refuses that answer before the resolver is reached (stricter than the
/// resolver's own P_RV_FAILED for it): the session is dropped, nothing is dialled or held, the plane is told
/// nothing more.
#[test]
fn a_mirror_of_an_exchange_holding_no_accepted_bridge_is_refused_and_nothing_is_dialled() {
    let plane = Plane {
        request: vec![It::Forward],
        media: call_route(),
        pieces: Mutex::new(VecDeque::from([vec![It::Respond(502), It::End]])),
        ..Plane::default()
    };
    let (host, log) = host(Some(MS_REMOTE | MS_MIRROR_ONLY), true);
    let mut far = far_answer();
    let (out, task) = walked(&plane, &host, mirror_leg(), &mut far);
    assert!(matches!(out, Err(SessionError::NotDriven)));
    assert!(log.lock().unwrap().dials.is_empty(), "never dialled");
    assert!(far.sent.is_empty(), "nothing reaches the far end");
    assert!(
        !shape(&plane).iter().any(|piece| piece.1 == 0),
        "no outcome of a dial is handed to the plane"
    );
    assert!(!task.held.contains_key(&0));
}

#[test]
fn with_no_media_service_the_leg_is_p_rv_failed_and_nothing_is_dialled() {
    let plane = refused_call(vec![It::Rendezvous(1, RV_ACCEPT, "caller-offer")]);
    let (host, log) = host(Some(MS_REMOTE | MS_MIRROR_ONLY), false);
    let mut far = far_answer();
    let (out, task) = walked(&plane, &host, mirror_leg(), &mut far);
    assert!(out.is_ok());
    assert!(log.lock().unwrap().dials.is_empty(), "never dialled");
    assert!(far.sent.is_empty());
    let (flags, bytes) = piece_on(&plane, FROM_CORE, 0);
    assert_eq!(flags, P_RV_FAILED);
    let (status, code, text) = refusal(&bytes);
    assert_eq!((status, code), (502, F_UNAVAILABLE));
    assert_eq!(text, "the media session is unavailable");
    assert!(!task.held.contains_key(&0));
}

/// Defence in depth: the session gate let the call through (the plane's route reads as declared) but the
/// generation's declaration the resolver re-checks holds none for the route: the accept and the dial are both
/// refused there, and nothing is dialled.
#[test]
fn a_route_that_declares_no_media_sessions_never_dials() {
    let plane = refused_call(vec![It::Rendezvous(1, RV_ACCEPT, "caller-offer")]);
    let (host, log) = host(None, true);
    let mut far = far_answer();
    let (out, _task) = walked(&plane, &host, mirror_leg(), &mut far);
    assert!(out.is_ok());
    assert!(log.lock().unwrap().dials.is_empty());
    assert_eq!(piece_on(&plane, FROM_CORE, 0).0, P_RV_FAILED);
}

#[test]
fn lines_open_a_leg_only_on_a_route_that_is_not_mirror_only() {
    let lines = || {
        vec![
            It::UpCarrier(CARRIER_DATAGRAM),
            It::Pair("media", b"audio"),
            It::Pair("channel", b"events"),
        ]
    };
    let declared =
        |flags: u32| MediaRule::Declared(busbar_ports::plane::RouteMedia { accepts: 1, flags });
    // MS_MIRROR_ONLY: lines are refused, nothing dialled. Row k1's session gate refuses the answer first
    // (the session is dropped, stricter than a P_RV_FAILED).
    let plane = Plane {
        media: declared(MS_REMOTE | MS_MIRROR_ONLY),
        ..refused_call(vec![It::Forward])
    };
    let (host_only, log) = host(Some(MS_REMOTE | MS_MIRROR_ONLY), true);
    let mut far = far_answer();
    let (out, _task) = walked(&plane, &host_only, lines(), &mut far);
    assert!(matches!(out, Err(SessionError::NotDriven)));
    assert!(log.lock().unwrap().dials.is_empty());

    // Defence in depth: a gate that let the lines through still meets the resolver's re-check of the
    // generation's declaration (mirror-only): P_RV_FAILED, nothing dialled.
    let plane = Plane {
        media: declared(MS_REMOTE),
        ..refused_call(vec![It::Forward])
    };
    let (host_only, log) = host(Some(MS_MIRROR_ONLY), true);
    let mut far = far_answer();
    let (out, _task) = walked(&plane, &host_only, lines(), &mut far);
    assert!(out.is_ok());
    assert!(log.lock().unwrap().dials.is_empty());
    assert_eq!(piece_on(&plane, FROM_CORE, 0).0, P_RV_FAILED);

    // A declared route without it: the lines are the opening, exactly as stated.
    let plane = Plane {
        media: declared(MS_REMOTE),
        ..refused_call(vec![It::Forward])
    };
    let (host_lines, log) = host(Some(MS_REMOTE), true);
    let mut far = far_answer();
    let (out, _task) = walked(&plane, &host_lines, lines(), &mut far);
    assert!(out.is_ok());
    assert_eq!(
        log.lock().unwrap().dials,
        vec![(7, caller_lines().write().unwrap().to_vec())]
    );
    assert_eq!(piece_on(&plane, FROM_CORE, 0).0, P_RENDEZVOUS);
    assert!(far.sent.is_empty(), "the leg itself is never sent");
}

/// The dial a media service holds ([`MediaHost::held_dial`]): asked, it fires the request's `cut` and never
/// completes. `asked` = the carrier was asked to dial; `dropped` = the held dial was let go.
struct HeldDial {
    cut: tokio_util::sync::CancellationToken,
    asked: Arc<AtomicBool>,
    dropped: Arc<AtomicBool>,
}

/// Sets its flag once dropped: the held dial's future was let go.
struct DropFlag(Arc<AtomicBool>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// A client side with a core-decided end ([`ClientSink::cut`]); what it is handed is taken.
struct CutClient(tokio_util::sync::CancellationToken);

impl ClientSink for CutClient {
    fn poll_items(
        &self,
        _: &mut std::task::Context<'_>,
        items: &mut Vec<ToClient>,
    ) -> std::task::Poll<bool> {
        items.clear();
        std::task::Poll::Ready(true)
    }

    fn cut(&self) -> Option<tokio_util::sync::CancellationToken> {
        Some(self.0.clone())
    }
}

struct CutEffects(CutClient);

impl Effects for CutEffects {
    fn emit(&self, _: u64, _: &[u8]) {}

    fn client(&self) -> Option<&dyn ClientSink> {
        Some(&self.0)
    }
}

/// ADMITTED-UNIT c4 (reviewer 1, 07:18): the walk's dial of a datagram leg (`dial_leg`, the transport's dial
/// through the media rendezvous, bounded only by its own timeout) is raced against the walk's one cut, as the
/// open's wait is. A cut that fires while the carrier holds the dial drops the dial at the cut: the walk ends
/// at once with `SessionError::Cut` (its owner settles the 502 cut once), nothing is held under the exchange,
/// no outcome of the dial reaches the plane, nothing goes to the far end, the member is not failed and no
/// usage is stated. Bounded: were the dial unraced, the walk would wait out the bound and fail here.
#[test]
fn a_cut_while_the_carrier_holds_the_dial_lets_the_dial_go_at_the_cut() {
    let plane = placed_call();
    let (open, _log) = host(Some(MS_REMOTE | MS_MIRROR_ONLY), true);
    let cut = tokio_util::sync::CancellationToken::new();
    let asked = Arc::new(AtomicBool::new(false));
    let dropped = Arc::new(AtomicBool::new(false));
    let host = MediaHost {
        held_dial: Some(HeldDial {
            cut: cut.clone(),
            asked: Arc::clone(&asked),
            dropped: Arc::clone(&dropped),
        }),
        ..open
    };
    *plane.upstream.lock().unwrap() = VecDeque::from([mirror_leg()]);
    let resolver = Resolver::new(&host, None)
        .with_route(7)
        .with_principal("alice", b"");
    let (mut task, first) = Task::begin(&plane, &req(), b"", &Quiet).unwrap();
    finish(task.resolve(first, &mut Vec::new(), &resolver, &Quiet)).unwrap();
    let mut members = Walk {
        queue: VecDeque::from([candidate("a")]),
        ..Walk::default()
    };
    let mut far = Far::default();
    let effects = CutEffects(CutClient(cut));
    // The bound is made inside the runtime `finish` builds: a `timeout` made outside it has no timer to register
    // with. Were the dial unraced, the bound elapses (`Err(Elapsed)`) and the walk's assertion below fails.
    let out = finish(async {
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            super::run_attempts(
                &mut task,
                &Wants::default(),
                "chat",
                "m",
                &mut members,
                &mut far,
                &resolver,
                &effects,
                &NoAudits,
            ),
        )
        .await
    });
    assert!(
        asked.load(Ordering::SeqCst),
        "the carrier was asked to dial"
    );
    assert!(
        matches!(out, Ok(Err(SessionError::Cut))),
        "the walk ends at the cut, not when the carrier's dial ends: {out:?}"
    );
    assert!(
        dropped.load(Ordering::SeqCst),
        "the held dial was let go at the cut"
    );
    assert!(
        !task.held.contains_key(&0),
        "nothing is held under the cut leg's exchange"
    );
    assert!(
        !shape(&plane)
            .iter()
            .any(|piece| piece.0 == FROM_CORE && piece.1 == 0),
        "no outcome of the held dial is handed to the plane"
    );
    assert!(far.sent.is_empty(), "nothing goes to the far end");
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
}
