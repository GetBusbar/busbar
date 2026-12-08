// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The message session after an upgrade (IF §8.6 MSG and UP_MSG, §12.27; owner decision 18): what the
//! relay hands the plane for each thing either side does, what it writes to each side from the plane's
//! answers, and how it ends. The plane is scripted; the far end, the member walk and the caller's side are
//! fakes that play one shared script, so the order of events is the script's.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use tokio::sync::mpsc;

use busbar_contract::plane::PER_SESSION;
use busbar_plugin_sdk::plane::{
    ATT_RETRY, AUDIT_DEGRADED, FC_SERVER, FROM_CLIENT, FROM_CORE, FROM_UPSTREAM, MSG_BINARY,
    MSG_FIN, MSG_TEXT, P_BINARY, P_BODY, P_CLIENT_GONE, P_END, P_ERROR, P_FIN, P_HEAD, P_TEXT,
    P_TIMER,
};
use busbar_ports::plane::{core_carrier, PlaneIn, PlaneOut, TargetIn};
use busbar_ports::PortError;

use super::{
    caller_close_code, piece_flags, ClientEvent, ClientMessages, DrainNotice, Ending, UpMessage,
};
use crate::plane_driver::port_intents::Resolver;
use crate::plane_driver::port_money::AuditRow;
use crate::plane_driver::port_serve::Books;
use crate::plane_driver::port_session::{
    finish, Calls, ClientSink, Effects, SessionError, Task, ToClient, UpExchange, Violation,
};
use crate::plane_driver::port_upstream::tests::{NoAudits, NoIntents, SessionMoney};
use crate::plane_driver::port_upstream::{
    run_attempts, Attempted, Candidate, Chunk, Failure, Members, SendFailed, TargetIdentity,
    UpChunks, UpOpen, UpSend, Wants,
};
use crate::plane_driver::usage::{Ending as UnitEnding, SessionUsage};

const TEXT: u32 = MSG_TEXT | MSG_FIN;
const BINARY: u32 = MSG_BINARY | MSG_FIN;

/// What the plane writes in one answer.
#[derive(Clone)]
enum It {
    Respond(u16),
    Header(&'static str, &'static [u8]),
    Msg(u32, &'static [u8]),
    /// A body piece of a reply that is not a message session.
    Body(&'static [u8]),
    End,
    Finish,
    Forward,
    UpCarrier(u32),
    UpPath(&'static str),
    UpMsg(u32, &'static [u8]),
    UpBody(&'static [u8]),
    UpEnd,
    UpCut,
    WakeAt(u64),
    Usage(&'static str, u64),
    Attempt(u32, u32),
    /// OUTPUT: what the answer states it hands the caller (its output document).
    Output(&'static [u8]),
    /// AUDIT (degraded): action, resource.
    Audit(&'static str, &'static str),
    /// STORE of this key (a write the relay never applies).
    Store(&'static [u8]),
    /// EMIT of these bytes on line carrier 7.
    Emit(&'static [u8]),
}

fn play(items: &[It], sink: &mut dyn FnMut(PlaneOut<'_>)) {
    for it in items {
        sink(match it {
            It::Respond(status) => PlaneOut::Respond { status: *status },
            It::Header(name, value) => PlaneOut::Header(name, value),
            It::Msg(flags, bytes) => PlaneOut::Msg {
                flags: *flags,
                bytes,
            },
            It::Body(bytes) => PlaneOut::Body(bytes),
            It::End => PlaneOut::End,
            It::Finish => PlaneOut::Finish,
            It::Forward => PlaneOut::Forward { stream: true },
            It::UpCarrier(carrier) => PlaneOut::UpCarrier {
                carrier: *carrier,
                outbound: 0,
            },
            It::UpPath(path) => PlaneOut::UpPath(path),
            It::UpMsg(flags, bytes) => PlaneOut::UpMsg {
                flags: *flags,
                bytes,
            },
            It::UpBody(bytes) => PlaneOut::UpBody(bytes),
            It::UpEnd => PlaneOut::UpEnd,
            It::UpCut => PlaneOut::UpCut,
            It::WakeAt(at) => PlaneOut::WakeAt(*at),
            It::Usage(class, amount) => PlaneOut::Ledger {
                thing: class,
                total_micros: *amount * 1_000_000,
            },
            It::Output(bytes) => PlaneOut::Output {
                content_type: "test.output",
                bytes,
            },
            It::Audit(action, resource) => PlaneOut::Audit {
                verdict: AUDIT_DEGRADED,
                action,
                resource,
            },
            It::Store(key) => PlaneOut::Store {
                flags: 0,
                ttl_s: 30,
                key,
                value: b"s",
            },
            It::Emit(bytes) => PlaneOut::Emit { carrier: 7, bytes },
            It::Attempt(verdict, class) => PlaneOut::Attempt {
                verdict: *verdict,
                class: *class,
                retry_after_s: 0,
                reason: "the far end refused the upgrade",
            },
        });
    }
}

/// One `piece` the plane was handed: from, exchange, flags, bytes.
type Handed = (u32, u32, u32, Vec<u8>);

#[derive(Default)]
struct Plane {
    upstream: Mutex<VecDeque<Vec<It>>>,
    pieces: Mutex<VecDeque<Vec<It>>>,
    handed: Mutex<Vec<Handed>>,
    /// The `piece` call (counted from 0) that fails, if any.
    fails_at: Option<usize>,
    /// How long the plane holds a caller's message before it answers (C-SESSION-ORDER).
    dwell: Option<Duration>,
    /// Every `piece` call's entry and exit, in call order.
    spans: Mutex<Vec<(Instant, Instant)>>,
    /// `piece` calls in progress right now: more than one is an interleaving.
    inside: AtomicUsize,
    /// The most `piece` calls ever in progress at once.
    most_inside: AtomicUsize,
    /// The plane states D_ENDING: it answers core's end-with-reason (P_ENDING).
    ending: bool,
}

impl Plane {
    fn handed(&self) -> Vec<Handed> {
        self.handed.lock().unwrap().clone()
    }
}

fn failed() -> PortError {
    PortError::Refused {
        code: 1,
        text: "no".into(),
        error: None,
    }
}

impl Calls for Plane {
    type Session = ();

    fn ending(&self) -> bool {
        self.ending
    }

    /// The usage classes this plane declared at describe: the only ones a session keeps.
    fn usage_metadata(&self) -> crate::plane_driver::port_session::UsageMetadata {
        let classes: Vec<busbar_ports::plane::UsageClass> =
            ["requests", "text_tokens_in", PER_SESSION]
                .into_iter()
                .map(|class| busbar_ports::plane::UsageClass {
                    class: class.into(),
                    expected_units: None,
                })
                .collect();
        (0, classes.into())
    }

    fn request(
        &self,
        _: &PlaneIn<'_>,
        _: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        play(&[It::Forward], sink);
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
        let entered = Instant::now();
        let inside = self.inside.fetch_add(1, Ordering::SeqCst) + 1;
        self.most_inside.fetch_max(inside, Ordering::SeqCst);
        let at = {
            let mut handed = self.handed.lock().unwrap();
            handed.push((from, exchange, flags, bytes.to_vec()));
            handed.len() - 1
        };
        if let Some(dwell) = self.dwell.filter(|_| from == FROM_CLIENT && flags != P_END) {
            std::thread::sleep(dwell);
        }
        let answered = if self.fails_at == Some(at) {
            Err(failed())
        } else {
            let items = self.pieces.lock().unwrap().pop_front().unwrap_or_default();
            play(&items, sink);
            Ok(())
        };
        self.inside.fetch_sub(1, Ordering::SeqCst);
        self.spans.lock().unwrap().push((entered, Instant::now()));
        answered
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
        Err(failed())
    }

    fn render(
        &self,
        _: &PlaneIn<'_>,
        _: u32,
        _: &[u8],
        _: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(failed())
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
            .unwrap_or_else(handshake);
        play(&items, sink);
        Ok(())
    }
}

/// The handshake request of a WebSocket far end, as a plane states it.
fn handshake() -> Vec<It> {
    vec![
        It::UpCarrier(core_carrier::FRAMED_DUPLEX),
        It::UpPath("/v1/duplex"),
    ]
}

/// One thing a side does, in the order the test says.
#[derive(Clone, Debug)]
enum Step {
    Caller(ClientEvent),
    Far(Result<Option<UpMessage>, SendFailed>),
}

/// The one script both sides play: a caller's step is put on the caller's queue (which the session's
/// [`ClientMessages`] reads) when it comes up, and the far end's step is ready only when it is the next
/// step and the caller's side read every step before it.
struct Script {
    steps: Mutex<VecDeque<Step>>,
    to_caller: mpsc::Sender<ClientEvent>,
    from_caller: Mutex<Option<mpsc::Receiver<ClientEvent>>>,
    /// The session's limit, where the caller's side states one (`None` = no limit).
    until: Mutex<Option<tokio::time::Instant>>,
}

impl Script {
    fn of(steps: Vec<Step>) -> Arc<Self> {
        // Room for every step: the caller's steps that come up together are queued together.
        let (to_caller, from_caller) = mpsc::channel(steps.len().max(1));
        let script = Self {
            steps: Mutex::new(steps.into()),
            to_caller,
            from_caller: Mutex::new(Some(from_caller)),
            until: Mutex::new(None),
        };
        script.hand_caller(&mut script.steps.lock().unwrap());
        Arc::new(script)
    }

    /// The caller's steps at the front go to the caller's queue, in order.
    fn hand_caller(&self, steps: &mut VecDeque<Step>) {
        while let Some(Step::Caller(_)) = steps.front() {
            let Some(Step::Caller(event)) = steps.pop_front() else {
                unreachable!("the step just seen");
            };
            self.to_caller
                .try_send(event)
                .expect("the caller's queue has room for every step");
        }
    }

    /// The caller's side of the session, over the caller's queue (made once per script).
    fn caller(&self) -> ClientMessages {
        let from_caller = self
            .from_caller
            .lock()
            .unwrap()
            .take()
            .expect("one caller's side per script");
        ClientMessages::new(from_caller, *self.until.lock().unwrap())
    }

    /// How many of the caller's steps are queued and not read.
    fn unread(&self) -> usize {
        self.to_caller.max_capacity() - self.to_caller.capacity()
    }

    /// The far end's next step. `Pending` while it is not the next one; the relay asks again each time it
    /// waits, so the caller's read lets it on.
    fn take_far(&self) -> Poll<Result<Option<UpMessage>, SendFailed>> {
        let mut steps = self.steps.lock().unwrap();
        if self.unread() > 0 || !matches!(steps.front(), Some(Step::Far(_))) {
            return Poll::Pending;
        }
        let Some(Step::Far(event)) = steps.pop_front() else {
            unreachable!("the step just seen");
        };
        self.hand_caller(&mut steps);
        Poll::Ready(event)
    }
}

fn says(flags: u32, bytes: &[u8]) -> Step {
    Step::Caller(ClientEvent::Message {
        flags,
        bytes: bytes::Bytes::copy_from_slice(bytes),
    })
}

fn answers(flags: u32, bytes: &[u8]) -> Step {
    Step::Far(Ok(Some(UpMessage {
        flags,
        bytes: bytes.to_vec(),
    })))
}

/// The caller's side: the sink the session writes to and the messages it reads.
struct Side {
    messages: ClientMessages,
    items: Mutex<Vec<ToClient>>,
    /// How many items the caller's side takes before it is gone (`None` = all).
    takes: Option<usize>,
    /// `false` = the request is not an upgrade: its client side takes no messages.
    upgrade: bool,
}

impl Side {
    fn new(script: &Script) -> Self {
        Self {
            messages: script.caller(),
            items: Mutex::new(Vec::new()),
            takes: None,
            upgrade: true,
        }
    }

    fn items(&self) -> Vec<ToClient> {
        self.items.lock().unwrap().clone()
    }

    /// Why the session was told it ends, when not in order (the relay tells it once).
    fn endings(&self) -> Vec<Ending> {
        self.messages.cause().into_iter().collect()
    }
}

impl ClientSink for Side {
    fn poll_items(&self, _: &mut Context<'_>, items: &mut Vec<ToClient>) -> Poll<bool> {
        let mut taken = self.items.lock().unwrap();
        for item in items.drain(..) {
            if self.takes.is_some_and(|takes| taken.len() >= takes) {
                return Poll::Ready(false);
            }
            taken.push(item);
        }
        Poll::Ready(true)
    }

    fn messages(&self) -> Option<&ClientMessages> {
        self.upgrade.then_some(&self.messages)
    }
}

/// The session's effects: the caller's side, and every usage total the session showed.
struct Fx<'a> {
    side: &'a Side,
    shown: Mutex<Vec<Vec<(String, u64)>>>,
    /// The unit reached its spend ceiling (the money cut it).
    cut: bool,
    /// OUTPUT-GATE-SESSIONS: the output gate its selection holds, if any.
    gate: Option<Arc<Gate>>,
    /// The bytes of every EMIT that left, in order.
    emitted: Mutex<Vec<Vec<u8>>>,
}

/// OUTPUT-GATE-SESSIONS: an output gate that rejects every window whose output document carries `rejects`,
/// and a window with no document (as core's gates do: they cannot decide it); one that `times_out` refuses
/// every window, as core refuses a gate that timed out (fail closed). It keeps each document it was asked
/// to screen.
struct Gate {
    rejects: &'static [u8],
    times_out: bool,
    screened: Mutex<Vec<Option<Vec<u8>>>>,
}

impl Gate {
    fn rejecting(rejects: &'static [u8]) -> Arc<Self> {
        Arc::new(Self {
            rejects,
            times_out: false,
            screened: Mutex::new(Vec::new()),
        })
    }

    fn timing_out() -> Arc<Self> {
        Arc::new(Self {
            rejects: b"",
            times_out: true,
            screened: Mutex::new(Vec::new()),
        })
    }

    fn screened(&self) -> Vec<Option<Vec<u8>>> {
        self.screened.lock().unwrap().clone()
    }
}

/// The refusal an output gate answers in these tests.
fn policy_refusal() -> SessionError {
    SessionError::CoreRefused(busbar_plugin_sdk::fail::refused::R_POLICY)
}

impl<'a> Fx<'a> {
    fn new(side: &'a Side) -> Self {
        Self {
            side,
            shown: Mutex::new(Vec::new()),
            cut: false,
            gate: None,
            emitted: Mutex::new(Vec::new()),
        }
    }

    fn last_shown(&self) -> Vec<(String, u64)> {
        self.shown
            .lock()
            .unwrap()
            .last()
            .cloned()
            .unwrap_or_default()
    }
}

fn totals(usage: &SessionUsage) -> Vec<(String, u64)> {
    let mut totals: Vec<(String, u64)> = usage
        .last()
        .iter()
        .map(|kept| (kept.class.to_string(), kept.amount))
        .collect();
    totals.sort();
    totals
}

impl Effects for Fx<'_> {
    fn emit(&self, _: u64, bytes: &[u8]) {
        self.emitted.lock().unwrap().push(bytes.to_vec());
    }

    fn client(&self) -> Option<&dyn ClientSink> {
        Some(self.side)
    }

    fn observed_usage(&self, usage: &SessionUsage) {
        self.shown.lock().unwrap().push(totals(usage));
    }

    fn budget_cut(&self) -> bool {
        self.cut
    }

    fn screens_output(&self) -> bool {
        self.gate.is_some()
    }

    fn screen_output<'s>(
        &'s self,
        output: Option<(Arc<str>, busbar_contract::secure::SecureVec)>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), SessionError>> + Send + 's>>
    {
        let verdict = self.gate.as_ref().map_or(Ok(()), |gate| {
            let document = output.map(|(_, document)| document.as_slice().to_vec());
            let rejected = gate.times_out
                || document.as_deref().is_none_or(|document| {
                    document
                        .windows(gate.rejects.len())
                        .any(|word| word == gate.rejects)
                });
            gate.screened.lock().unwrap().push(document);
            if rejected {
                Err(policy_refusal())
            } else {
                Ok(())
            }
        });
        Box::pin(std::future::ready(verdict))
    }
}

/// What the far end was written and how often the engine closed it.
#[derive(Default)]
struct Wire {
    written: Mutex<Vec<(u32, Vec<u8>)>>,
    closed: AtomicUsize,
    /// Each close the engine asked for, in order: `true` = orderly (the plane's UP_END), `false` = a cut.
    closes: Mutex<Vec<bool>>,
    /// How many messages the far end takes before a write fails (`None` = all).
    takes: Option<usize>,
    /// The request body is open (UP_OPEN): the far end may end its answer and still be written to.
    open_body: bool,
    /// The code the far end closed with, where its failure is its own close with a code.
    close_code: Option<u32>,
    /// The body pieces of a reply that is not a message session, in order (none = it ends at its head).
    chunks: Mutex<VecDeque<Vec<u8>>>,
    /// How many times the engine asked the far end for the next piece of its reply.
    reads: AtomicUsize,
}

impl Wire {
    fn written(&self) -> Vec<(u32, Vec<u8>)> {
        self.written.lock().unwrap().clone()
    }
}

/// The rest of one far end's answer.
struct Rest {
    script: Arc<Script>,
    wire: Arc<Wire>,
    queued: Vec<(u32, Vec<u8>)>,
}

impl UpChunks for Rest {
    async fn next(&mut self) -> Result<Option<Chunk>, SendFailed> {
        self.wire.reads.fetch_add(1, Ordering::SeqCst);
        Ok(self
            .wire
            .chunks
            .lock()
            .unwrap()
            .pop_front()
            .map(Chunk::Body))
    }

    async fn next_message(&mut self) -> Result<Option<UpMessage>, SendFailed> {
        let script = Arc::clone(&self.script);
        std::future::poll_fn(|_| script.take_far()).await
    }

    async fn write_message(&mut self, flags: u32, bytes: Vec<u8>) -> bool {
        let mut written = self.wire.written.lock().unwrap();
        if self.wire.takes.is_some_and(|takes| written.len() >= takes) {
            return false;
        }
        written.push((flags, bytes));
        true
    }

    async fn close(&mut self, orderly: bool) -> bool {
        self.wire.closed.fetch_add(1, Ordering::SeqCst);
        self.wire.closes.lock().unwrap().push(orderly);
        false
    }

    fn take_queued(&mut self) -> Vec<(u32, Vec<u8>)> {
        std::mem::take(&mut self.queued)
    }

    fn close_code(&self) -> Option<u32> {
        self.wire.close_code
    }

    fn open_request_body(&self) -> bool {
        self.wire.open_body
    }
}

/// The carrier: each open answers the next status of `answers` (or fails), and keeps what it was sent.
struct Far {
    script: Arc<Script>,
    wire: Arc<Wire>,
    answers: VecDeque<Result<u16, SendFailed>>,
    sent: Vec<(String, u32, String)>,
}

impl Far {
    fn new(script: &Arc<Script>, answers: Vec<Result<u16, SendFailed>>) -> Self {
        Self {
            script: Arc::clone(script),
            wire: Arc::new(Wire::default()),
            answers: answers.into(),
            sent: Vec::new(),
        }
    }
}

impl UpSend for Far {
    type Rest<'a> = Rest;

    async fn open<'a>(
        &'a mut self,
        member: &'a Candidate,
        mut exchange: UpExchange,
    ) -> Result<UpOpen<Rest>, SendFailed> {
        self.sent.push((
            member.upstream.to_string(),
            exchange.carrier,
            exchange.path.as_deref().unwrap_or_default().to_owned(),
        ));
        let status = self.answers.pop_front().unwrap_or(Err(SendFailed))?;
        Ok(UpOpen {
            status,
            headers: vec![(b"sec-websocket-protocol".to_vec(), b"duplex-proto".to_vec())],
            rest: Rest {
                script: Arc::clone(&self.script),
                wire: Arc::clone(&self.wire),
                // As the egress carrier does: messages beside the handshake head wait for the 101.
                queued: std::mem::take(&mut exchange.msgs),
            },
        })
    }
}

#[derive(Default)]
struct Walk {
    queue: VecDeque<Candidate>,
    failed: Vec<(String, u32)>,
    served: Vec<String>,
}

impl Members for Walk {
    async fn next(&mut self, _: &Wants) -> Option<Candidate> {
        self.queue.pop_front()
    }

    fn declined(&mut self, _: &Candidate) {}

    fn failed(&mut self, member: &Candidate, failure: &Failure) {
        self.failed
            .push((member.upstream.to_string(), failure.verdict));
    }

    fn served(&mut self, member: &Candidate) {
        self.served.push(member.upstream.to_string());
    }
}

fn walk(names: &[&str]) -> Walk {
    Walk {
        queue: names
            .iter()
            .map(|name| Candidate {
                member_set: "pool".into(),
                qualified_member: "fixture-member".into(),
                identity: TargetIdentity::Registration,
                resource: None,
                upstream: (*name).into(),
                provider: "{}".into(),
                base_path: "/v1".into(),
                flags: 0,
                params: Vec::new(),
            })
            .collect(),
        ..Walk::default()
    }
}

fn req() -> PlaneIn<'static> {
    PlaneIn {
        route: 1,
        flags: 0,
        auth: 1,
        method: "GET",
        path: "/v1/duplex",
        query: "",
        headers: &[],
        identity: &[],
        request_id: 1,
        carrier: 0,
        work: "",
        ticket_record: &[],
    }
}

fn pieces(plane: &Plane, answers: Vec<Vec<It>>) {
    *plane.pieces.lock().unwrap() = answers.into();
}

/// One upgrade session over one member that answers 101, driven to the end of its attempt walk.
struct Session {
    plane: Plane,
    script: Arc<Script>,
    /// The unit is over its spend ceiling from the start.
    cut: bool,
    /// OUTPUT-GATE-SESSIONS: the output gate the unit's selection holds, if any.
    gate: Option<Arc<Gate>>,
}

/// The session's books: every audit row written on them (`action resource`), in order.
#[derive(Default)]
struct Ledger(Mutex<Vec<String>>);

impl Books for Ledger {
    fn ended(&self, _: UnitEnding, _: &SessionUsage) {}
    fn audit(&self, row: &AuditRow) {
        self.0
            .lock()
            .unwrap()
            .push(format!("{} {}", row.action, row.resource));
    }
}

struct Ran {
    result: Result<Attempted, SessionError>,
    /// The audit rows the session's books were written (`action resource`), in order.
    audits: Vec<String>,
    plane: Plane,
    side_items: Vec<ToClient>,
    endings: Vec<Ending>,
    wire: Arc<Wire>,
    usage: Vec<(String, u64)>,
    last_shown: Vec<(String, u64)>,
    /// The caller's steps queued and never read by the session.
    caller_unread: usize,
    /// The bytes of every EMIT that left, in order.
    emitted: Vec<Vec<u8>>,
}

impl Session {
    fn new(steps: Vec<Step>, answers: Vec<Vec<It>>) -> Self {
        let plane = Plane::default();
        pieces(&plane, answers);
        Self {
            plane,
            script: Script::of(steps),
            cut: false,
            gate: None,
        }
    }

    fn run(self) -> Ran {
        self.run_with(|_| {}, |_| {})
    }

    fn run_with(self, side: impl FnOnce(&mut Side), wire: impl FnOnce(&mut Wire)) -> Ran {
        let Self {
            plane,
            script,
            cut,
            gate,
        } = self;
        let mut caller = Side::new(&script);
        side(&mut caller);
        let mut far = Far::new(&script, vec![Ok(101)]);
        let mut shaped = Wire::default();
        wire(&mut shaped);
        far.wire = Arc::new(shaped);
        let wire = Arc::clone(&far.wire);
        let mut fx = Fx::new(&caller);
        fx.cut = cut;
        fx.gate = gate;
        let mut members = walk(&["a"]);
        let ledger = Ledger::default();
        let (result, usage) = {
            let (mut task, _first) = Task::begin(&plane, &req(), b"", &fx).unwrap();
            let result = finish(run_attempts(
                &mut task,
                &Wants::default(),
                "duplex-proto",
                "model",
                &mut members,
                &mut far,
                &Resolver::new(&NoIntents, None).with_books(&ledger),
                &fx,
                &ledger,
            ));
            (result, totals(task.usage()))
        };
        let last_shown = fx.last_shown();
        let endings = caller.endings();
        Ran {
            result,
            side_items: caller.items(),
            audits: ledger.0.into_inner().unwrap(),
            endings,
            wire,
            usage,
            last_shown,
            caller_unread: script.unread(),
            emitted: fx.emitted.into_inner().unwrap(),
            plane,
        }
    }
}

fn commit() -> Vec<It> {
    vec![
        It::Respond(101),
        It::Header("sec-websocket-protocol", b"duplex-proto"),
    ]
}

fn over() -> Vec<It> {
    vec![It::UpEnd, It::End, It::Finish]
}

fn client_view(items: &[ToClient]) -> Vec<String> {
    items
        .iter()
        .map(|item| match item {
            ToClient::Head { status, .. } => format!("head {status}"),
            ToClient::Msg { flags, bytes } => {
                format!("msg {flags} {}", String::from_utf8_lossy(bytes))
            }
            ToClient::End => "end".to_owned(),
            other => format!("{other:?}"),
        })
        .collect()
}

#[test]
fn a_text_and_a_binary_message_are_relayed_each_way_through_the_plane() {
    let ran = Session::new(
        vec![
            says(TEXT, b"hi"),
            answers(TEXT, b"yo"),
            says(BINARY, &[1, 2]),
            answers(BINARY, &[3, 4]),
            Step::Caller(ClientEvent::Closed),
        ],
        vec![
            [commit(), vec![It::UpMsg(TEXT, b"lock")]].concat(),
            vec![It::UpMsg(TEXT, b"hi")],
            vec![It::Msg(TEXT, b"yo")],
            vec![It::UpMsg(BINARY, &[1, 2])],
            vec![It::Msg(BINARY, &[3, 4])],
            over(),
        ],
    )
    .run();
    assert!(
        matches!(&ran.result, Ok(Attempted::Served { member, attempts: 1, .. }) if &**member == "a"),
        "{:?}",
        ran.result
    );
    let handed = ran.plane.handed();
    assert_eq!(handed[0].0, FROM_UPSTREAM);
    assert_eq!(handed[0].2, P_HEAD, "the far end's 101 is its head");
    assert_eq!(
        handed[1..],
        [
            (FROM_CLIENT, 0, P_TEXT | P_FIN, b"hi".to_vec()),
            (FROM_UPSTREAM, 0, P_TEXT | P_FIN, b"yo".to_vec()),
            (FROM_CLIENT, 0, P_BINARY | P_FIN, vec![1, 2]),
            (FROM_UPSTREAM, 0, P_BINARY | P_FIN, vec![3, 4]),
            (FROM_CLIENT, 0, P_END, Vec::new()),
        ]
    );
    assert_eq!(
        ran.wire.written(),
        [
            (TEXT, b"lock".to_vec()),
            (TEXT, b"hi".to_vec()),
            (BINARY, vec![1, 2]),
        ],
        "the far end is written only what the plane wrote for it, in its order"
    );
    assert_eq!(
        client_view(&ran.side_items),
        [
            "head 101".to_owned(),
            format!("msg {TEXT} yo"),
            format!("msg {BINARY} \u{3}\u{4}"),
            "end".to_owned(),
        ]
    );
    assert_eq!(
        ran.wire.closed.load(Ordering::SeqCst),
        1,
        "the engine closes the far end once"
    );
    assert!(ran.endings.is_empty(), "an orderly end states no cause");
}

#[test]
fn a_relayed_answers_audit_rows_are_booked_on_the_sessions_books_once_each() {
    // The plane states what it could not carry as AUDIT rows: on the answer that commits, on a caller's
    // message and on a far end's message. Each goes on the session's books, once, in the order stated.
    let ran = Session::new(
        vec![
            says(TEXT, b"hi"),
            answers(TEXT, b"yo"),
            Step::Caller(ClientEvent::Closed),
        ],
        vec![
            [commit(), vec![It::Audit("plane.committed", "/head")]].concat(),
            vec![
                It::UpMsg(TEXT, b"hi"),
                It::Audit("plane.request_dropped", "/frames/0/a"),
            ],
            vec![
                It::Msg(TEXT, b"yo"),
                It::Audit("plane.response_dropped", "/frames/1/b"),
            ],
            over(),
        ],
    )
    .run();
    assert!(
        matches!(&ran.result, Ok(Attempted::Served { attempts: 1, .. })),
        "{:?}",
        ran.result
    );
    assert_eq!(
        ran.audits,
        [
            "plane.committed /head",
            "plane.request_dropped /frames/0/a",
            "plane.response_dropped /frames/1/b",
        ],
        "every row a relayed answer states is booked once"
    );
}

#[test]
fn the_101_carries_the_planes_own_pairs() {
    let ran = Session::new(
        vec![Step::Caller(ClientEvent::Closed)],
        vec![commit(), over()],
    )
    .run();
    let Some(ToClient::Head { status, fields }) = ran.side_items.first() else {
        panic!("no head: {:?}", ran.side_items);
    };
    assert_eq!(*status, 101);
    assert_eq!(
        fields,
        &vec![(b"sec-websocket-protocol".to_vec(), b"duplex-proto".to_vec())],
        "the subprotocol the plane chose is what the caller is answered"
    );
}

#[test]
fn a_far_end_that_refuses_the_handshake_is_answered_before_any_101() {
    // The caller already said something: it is never read before a 101.
    let script = Script::of(vec![says(TEXT, b"early")]);
    let plane = Plane::default();
    // The first member answers 503: the plane fails the attempt. The second cannot be reached.
    pieces(&plane, vec![vec![It::Attempt(ATT_RETRY, FC_SERVER)]]);
    let caller = Side::new(&script);
    let fx = Fx::new(&caller);
    let mut far = Far::new(&script, vec![Ok(503), Err(SendFailed)]);
    let mut members = walk(&["a", "b"]);
    let (mut task, _first) = Task::begin(&plane, &req(), b"", &fx).unwrap();
    let result = finish(run_attempts(
        &mut task,
        &Wants::default(),
        "duplex-proto",
        "model",
        &mut members,
        &mut far,
        &Resolver::new(&NoIntents, None),
        &fx,
        &NoAudits,
    ));
    assert!(
        matches!(result, Ok(Attempted::Exhausted { attempts: 2, .. })),
        "{result:?}"
    );
    assert_eq!(
        far.sent,
        [
            (
                "a".to_owned(),
                core_carrier::FRAMED_DUPLEX,
                "/v1/duplex".to_owned()
            ),
            (
                "b".to_owned(),
                core_carrier::FRAMED_DUPLEX,
                "/v1/duplex".to_owned()
            ),
        ]
    );
    assert_eq!(members.failed.len(), 2);
    assert!(members.served.is_empty());
    assert!(
        caller.items().is_empty(),
        "nothing reaches the caller before a member accepted: no 101, so the answer is still HTTP's"
    );
    assert_eq!(
        script.unread(),
        1,
        "the caller's side is not read before the 101"
    );
    assert!(far.wire.written().is_empty(), "no message before a 101");
}

#[test]
fn the_far_ends_close_ends_the_session_and_the_caller_is_closed_in_order() {
    let ran = Session::new(
        vec![answers(TEXT, b"bye"), Step::Far(Ok(None))],
        vec![
            commit(),
            vec![It::Msg(TEXT, b"bye")],
            vec![It::End, It::Finish],
        ],
    )
    .run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert_eq!(
        ran.plane.handed().last(),
        Some(&(FROM_UPSTREAM, 0, P_END, Vec::new()))
    );
    assert_eq!(
        client_view(&ran.side_items),
        [
            "head 101".to_owned(),
            format!("msg {TEXT} bye"),
            "end".to_owned()
        ]
    );
    assert_eq!(
        ran.wire.closed.load(Ordering::SeqCst),
        0,
        "a far end that closed is not closed again"
    );
    assert!(ran.endings.is_empty());
}

#[test]
fn a_caller_that_drops_ends_the_session_and_what_the_plane_stated_is_what_settles() {
    let ran = Session::new(
        vec![says(TEXT, b"a"), Step::Caller(ClientEvent::Gone)],
        vec![
            [commit(), vec![It::Usage("requests", 1)]].concat(),
            vec![It::UpMsg(TEXT, b"a"), It::Usage("text_tokens_in", 7)],
            // A LEDGER row is the total so far: 7, then 9.
            [vec![It::Usage("text_tokens_in", 9)], over()].concat(),
        ],
    )
    .run();
    assert!(
        matches!(&ran.result, Ok(Attempted::Served { .. })),
        "a dropped caller is an end of the session, not a failure of the walk: {:?}",
        ran.result
    );
    assert_eq!(
        ran.plane.handed().last(),
        Some(&(FROM_CORE, 0, P_CLIENT_GONE, Vec::new())),
        "the plane is told the caller went away, so it can state its final total"
    );
    let stated = vec![
        ("requests".to_owned(), 1_000_000),
        ("text_tokens_in".to_owned(), 9_000_000),
    ];
    assert_eq!(
        ran.usage, stated,
        "the session's usage is its running total"
    );
    assert_eq!(
        ran.last_shown, stated,
        "the total a cut unit settles on is the one the session showed last"
    );
    assert_eq!(
        ran.wire.closed.load(Ordering::SeqCst),
        1,
        "the far end is let go"
    );
    assert_eq!(
        client_view(&ran.side_items),
        ["head 101"],
        "nothing is handed to a caller that is gone"
    );
}

#[test]
fn a_callers_side_that_takes_nothing_more_is_a_caller_that_went_away() {
    let ran = Session::new(
        vec![answers(TEXT, b"x")],
        vec![commit(), vec![It::Msg(TEXT, b"x")], vec![It::Finish]],
    )
    // The caller's side takes the 101 and then nothing.
    .run_with(|side| side.takes = Some(1), |_| {});
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    let handed = ran.plane.handed();
    assert_eq!(
        handed
            .iter()
            .filter(|piece| piece.2 == P_CLIENT_GONE)
            .count(),
        1,
        "the plane is told once: {handed:?}"
    );
    assert_eq!(ran.wire.closed.load(Ordering::SeqCst), 1);
}

#[test]
fn a_far_end_that_fails_mid_session_is_told_to_the_plane_and_to_the_callers_close() {
    let ran = Session::new(
        vec![Step::Far(Err(SendFailed))],
        vec![commit(), vec![It::End, It::Finish]],
    )
    .run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    let handed = ran.plane.handed();
    let (from, exchange, flags, bytes) = handed.last().unwrap();
    assert_eq!((*from, *exchange, *flags), (FROM_UPSTREAM, 0, P_ERROR));
    assert!(
        String::from_utf8_lossy(bytes).contains("the upstream failed"),
        "one REFUSAL names the failure"
    );
    assert_eq!(
        ran.endings,
        [Ending::UpstreamFailed],
        "the caller's close is not the orderly one"
    );
    assert_eq!(client_view(&ran.side_items), ["head 101", "end"]);
}

#[test]
fn a_far_end_that_takes_no_more_messages_has_failed() {
    let ran = Session::new(
        vec![says(TEXT, b"a")],
        vec![
            commit(),
            vec![It::UpMsg(TEXT, b"a")],
            vec![It::End, It::Finish],
        ],
    )
    .run_with(|_| {}, |wire| wire.takes = Some(0));
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert_eq!(ran.plane.handed().last().unwrap().2, P_ERROR);
    assert_eq!(ran.endings, [Ending::UpstreamFailed]);
    assert!(ran.wire.written().is_empty());
}

#[test]
fn the_planes_wake_time_is_answered_with_a_timer_piece() {
    // A wake time already passed: the session's ceiling.
    let ran = Session::new(
        Vec::new(),
        vec![[commit(), vec![It::WakeAt(0)]].concat(), over()],
    )
    .run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert_eq!(
        ran.plane.handed().last(),
        Some(&(FROM_CORE, 0, P_TIMER, Vec::new()))
    );
    assert_eq!(client_view(&ran.side_items), ["head 101", "end"]);
    assert_eq!(ran.wire.closed.load(Ordering::SeqCst), 1);
}

#[test]
fn a_body_on_the_message_exchange_is_the_planes_breach() {
    let ran = Session::new(
        vec![says(TEXT, b"a")],
        vec![commit(), vec![It::UpBody(b"not a message")]],
    )
    .run();
    assert!(
        matches!(
            ran.result,
            Err(SessionError::Violation(Violation::BadRecords))
        ),
        "{:?}",
        ran.result
    );
    assert_eq!(
        ran.wire.closed.load(Ordering::SeqCst),
        1,
        "the far end is let go on the error path too"
    );
    assert!(ran.wire.written().is_empty());
}

#[test]
fn a_plane_call_that_fails_mid_session_ends_it_and_lets_the_far_end_go() {
    let mut session = Session::new(
        vec![says(TEXT, b"a"), says(TEXT, b"b")],
        vec![
            [commit(), vec![It::Usage("requests", 1)]].concat(),
            vec![It::UpMsg(TEXT, b"a"), It::Usage("text_tokens_in", 4)],
        ],
    );
    // The head is call 0, the first message call 1; the second message's call fails.
    session.plane.fails_at = Some(2);
    let ran = session.run();
    assert!(
        matches!(ran.result, Err(SessionError::Port(_))),
        "{:?}",
        ran.result
    );
    assert_eq!(ran.wire.closed.load(Ordering::SeqCst), 1);
    assert_eq!(
        ran.last_shown,
        [
            ("requests".to_owned(), 1_000_000),
            ("text_tokens_in".to_owned(), 4_000_000)
        ],
        "what was stated before the failure is still what the unit settles on"
    );
}

#[test]
fn messages_the_upstream_answer_wrote_wait_for_the_101_and_go_first() {
    let session = Session::new(
        vec![Step::Far(Ok(None))],
        vec![
            [commit(), vec![It::UpMsg(TEXT, b"lock")]].concat(),
            vec![It::End, It::Finish],
        ],
    );
    *session.plane.upstream.lock().unwrap() =
        vec![[handshake(), vec![It::UpMsg(TEXT, b"early")]].concat()].into();
    let ran = session.run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert_eq!(
        ran.wire.written(),
        [(TEXT, b"early".to_vec()), (TEXT, b"lock".to_vec())]
    );
}

#[test]
fn a_message_for_the_far_end_in_pieces_is_written_whole() {
    let ran = Session::new(
        vec![says(TEXT, b"abcd"), Step::Caller(ClientEvent::Closed)],
        vec![
            commit(),
            vec![It::UpMsg(MSG_TEXT, b"ab"), It::UpMsg(TEXT, b"cd")],
            over(),
        ],
    )
    .run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert_eq!(ran.wire.written(), [(TEXT, b"abcd".to_vec())]);
}

/// PROOF-093-D:50 (cut/TESTS.tsv:607, owed by P095): a plane's empty far-bound message (UP_MSG with no
/// bytes, a whole message of each kind) is a message: it is written to the far end, in the plane's
/// order, and never dropped for being empty.
#[test]
fn a_dialed_session_writes_an_empty_frame_that_states_no_route() {
    let ran = Session::new(
        vec![says(TEXT, b"ping"), Step::Caller(ClientEvent::Closed)],
        vec![
            [commit(), vec![It::UpMsg(TEXT, b"")]].concat(),
            vec![
                It::UpMsg(BINARY, b""),
                It::UpMsg(TEXT, b"ping"),
                It::UpMsg(TEXT, b""),
            ],
            over(),
        ],
    )
    .run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert_eq!(
        ran.wire.written(),
        [
            (TEXT, Vec::new()),
            (BINARY, Vec::new()),
            (TEXT, b"ping".to_vec()),
            (TEXT, Vec::new()),
        ],
        "every empty message the plane wrote for the far end is written to it, as its kind, in order"
    );
}

/// PROOF-093-F:124 (cut-root/TESTS.tsv:393, owed by P095): a reply whose taker is bounded (a nested
/// child's reply, `NEST_REPLY_MAX`: `root/native_nests.rs` `Reply` takes nothing past its bound,
/// proven by root `tests/native_nests.rs` `reply_bound_covers_headers_and_body_and_cannot_recover_after_overflow`)
/// stops its producer at that bound: once the taker refuses a piece, the engine asks the far end for
/// nothing more and feeds the plane nothing more, so the rest of the reply is never read, let alone
/// collected whole.
#[test]
fn a_nested_declared_length_reply_stops_its_producer_at_the_existing_bound() {
    let ran = Session::new(
        Vec::new(),
        vec![
            vec![It::Respond(200), It::Header("content-length", b"5")],
            vec![It::Body(b"1")],
            vec![It::Body(b"2")],
            vec![It::Body(b"3")],
            vec![It::Body(b"4")],
            vec![It::Body(b"5")],
            vec![It::End],
        ],
    )
    .run_with(
        // A reply taker that holds the head and one piece (its bound), and refuses the next.
        |side| {
            side.upgrade = false;
            side.takes = Some(2);
        },
        |wire| {
            *wire.chunks.lock().unwrap() = (1..=5_u8).map(|n| vec![b'0' + n]).collect();
        },
    );
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert_eq!(
        ran.wire.reads.load(Ordering::SeqCst),
        2,
        "the far end is asked for the piece that met the bound and for nothing after it"
    );
    assert_eq!(
        ran.wire.chunks.lock().unwrap().len(),
        3,
        "the rest of the declared reply is never read"
    );
    assert_eq!(
        ran.plane
            .handed()
            .iter()
            .filter(|piece| piece.0 == FROM_UPSTREAM)
            .map(|piece| piece.2)
            .collect::<Vec<_>>(),
        [P_HEAD, P_BODY, P_BODY],
        "the plane (the producer) is fed nothing past the piece its taker refused"
    );
    assert_eq!(
        ran.side_items,
        [
            ToClient::Head {
                status: 200,
                fields: vec![(b"content-length".to_vec(), b"5".to_vec())],
            },
            ToClient::Body(bytes::Bytes::from_static(b"1")),
        ],
        "the taker holds only what fit its bound"
    );
}

#[test]
fn a_request_that_is_not_an_upgrade_is_never_relayed() {
    // The same plane and far end, on a client side that takes no messages (any request but an upgrade).
    // The caller said something: a client side that takes no messages never reads it.
    let ran = Session::new(vec![says(TEXT, b"early")], vec![commit(), vec![It::End]])
        .run_with(|side| side.upgrade = false, |_| {});
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert_eq!(ran.caller_unread, 1, "no message is read from the caller");
    let handed = ran.plane.handed();
    assert_eq!(
        handed.iter().map(|piece| piece.2).collect::<Vec<_>>(),
        [P_HEAD, P_END],
        "the reply is fed as a reply: its head and its end"
    );
    assert!(ran.wire.written().is_empty());
}

#[test]
fn the_piece_flags_are_the_transports_message_flags() {
    assert_eq!(piece_flags(MSG_TEXT | MSG_FIN), P_TEXT | P_FIN);
    assert_eq!(piece_flags(MSG_BINARY | MSG_FIN), P_BINARY | P_FIN);
    assert_eq!(piece_flags(MSG_TEXT), P_TEXT);
    assert_eq!(piece_flags(MSG_BINARY), P_BINARY);
    assert_eq!(
        piece_flags(MSG_FIN),
        P_BINARY | P_FIN,
        "a piece that states no kind is bytes, and still a message"
    );
}

/// A committed session whose far end ends failed, having closed with `code` (`None` = with none).
fn closed_with(code: Option<u32>) -> Ran {
    Session::new(
        vec![Step::Far(Err(SendFailed))],
        vec![commit(), vec![It::End, It::Finish]],
    )
    .run_with(|_| {}, |wire| wire.close_code = code)
}

#[test]
fn a_text_message_of_the_far_end_reaches_the_caller_as_text_and_a_binary_one_as_binary() {
    let ran = Session::new(
        vec![
            answers(TEXT, b"words"),
            answers(BINARY, &[0, 255]),
            answers(MSG_TEXT, b"wo"),
            answers(TEXT, b"rds"),
            Step::Far(Ok(None)),
        ],
        vec![
            commit(),
            vec![It::Msg(TEXT, b"words")],
            vec![It::Msg(BINARY, &[0, 255])],
            vec![It::Msg(MSG_TEXT, b"wo")],
            vec![It::Msg(TEXT, b"rds")],
            vec![It::End, It::Finish],
        ],
    )
    .run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    let from_far: Vec<(u32, Vec<u8>)> = ran
        .plane
        .handed()
        .into_iter()
        .filter(|piece| piece.0 == FROM_UPSTREAM && piece.2 & (P_TEXT | P_BINARY) != 0)
        .map(|piece| (piece.2, piece.3))
        .collect();
    assert_eq!(
        from_far,
        [
            (P_TEXT | P_FIN, b"words".to_vec()),
            (P_BINARY | P_FIN, vec![0, 255]),
            (P_TEXT, b"wo".to_vec()),
            (P_TEXT | P_FIN, b"rds".to_vec()),
        ],
        "the plane is handed each piece as the kind the far end stated, a fragment included"
    );
    let to_caller: Vec<(u32, Vec<u8>)> = ran
        .side_items
        .iter()
        .filter_map(|item| match item {
            ToClient::Msg { flags, bytes } => Some((*flags, bytes.to_vec())),
            _ => None,
        })
        .collect();
    assert_eq!(
        to_caller,
        [
            (TEXT, b"words".to_vec()),
            (BINARY, vec![0, 255]),
            (MSG_TEXT, b"wo".to_vec()),
            (TEXT, b"rds".to_vec()),
        ],
        "and the caller is written the kind the plane answered with"
    );
}

#[test]
fn a_far_end_close_code_the_protocol_lets_an_endpoint_send_reaches_the_caller() {
    for code in [1001_u16, 1003, 1008, 1013, 3000, 4000, 4999] {
        let ran = closed_with(Some(u32::from(code)));
        assert!(ran.result.is_ok(), "{:?}", ran.result);
        assert_eq!(
            ran.endings,
            [Ending::UpstreamClosed(code)],
            "the caller's close carries the far end's own code {code}"
        );
        // The plane is told what it is told of every far end that did not end in order.
        assert_eq!(ran.plane.handed().last().unwrap().2, P_ERROR);
    }
}

#[test]
fn a_far_end_close_code_no_endpoint_may_send_does_not_reach_the_caller() {
    // RFC 6455 section 7.4.1: 1005, 1006 and 1015 are never set in a close frame, 1004 is reserved;
    // section 7.4.2: under 1000 is not used, 1016 to 2999 is the protocol's and unassigned, above 4999 is
    // no code. The engine's own stall cut (`RESET_STALLED`) is no wire code either.
    for code in [
        0_u32,
        999,
        1004,
        1005,
        1006,
        1014,
        1015,
        1016,
        2999,
        5000,
        65_536 + 1001,
        0xFFFF_0001,
    ] {
        let ran = closed_with(Some(code));
        assert!(ran.result.is_ok(), "{:?}", ran.result);
        assert_eq!(
            ran.endings,
            [Ending::UpstreamFailed],
            "code {code} is written as the failure's close"
        );
    }
    assert_eq!(closed_with(None).endings, [Ending::UpstreamFailed]);
}

#[test]
fn the_callers_close_code_is_the_far_ends_only_where_an_endpoint_may_send_it() {
    for code in (1000_u16..=1003).chain(1007..=1013).chain(3000..=4999) {
        assert_eq!(caller_close_code(u32::from(code)), Some(code), "{code}");
    }
    for code in (0_u32..1000)
        .chain(1004..=1006)
        .chain(1014..3000)
        .chain(5000..=70_000)
    {
        assert_eq!(caller_close_code(code), None, "{code}");
    }
    assert_eq!(caller_close_code(u32::MAX), None);
}

/// C-SESSION-ORDER (ABI-MIN3-INTERFACE §14; the arm busbar-plugin-test `c_session_order.rs` named): a plane
/// session with WAKE_AT. The timer piece and a caller's piece are delivered by the session's one task in turn,
/// never interleaved: each is handed once, the plane's answer to one is applied before the other is handed, and
/// no two `piece` calls are ever in progress at once. Two races: both ready at the same moment (the session's
/// pick between them is free, so it is run many times), and the wake time passing while the plane is still
/// answering the caller's piece (the timer waits for that answer).
#[test]
fn c_session_order_timer_and_client_pieces_are_delivered_in_turn() {
    // Both ready at once: the wake time already passed at the commit, and the caller's message is waiting.
    for round in 0..64 {
        let ran = Session::new(
            vec![says(TEXT, b"c"), Step::Caller(ClientEvent::Closed)],
            vec![
                [commit(), vec![It::WakeAt(0)]].concat(),
                vec![It::Msg(TEXT, b"1")],
                vec![It::Msg(TEXT, b"2")],
                [vec![It::Msg(TEXT, b"3")], over()].concat(),
            ],
        )
        .run();
        assert!(ran.result.is_ok(), "round {round}: {:?}", ran.result);
        let handed = ran.plane.handed();
        let after_head: Vec<(u32, u32)> = handed[1..]
            .iter()
            .map(|(from, _, flags, _)| (*from, *flags))
            .collect();
        let timer = (FROM_CORE, P_TIMER);
        let message = (FROM_CLIENT, P_TEXT | P_FIN);
        let close = (FROM_CLIENT, P_END);
        assert_eq!(
            after_head.iter().filter(|piece| **piece == timer).count(),
            1,
            "round {round}: the timer is handed once: {after_head:?}"
        );
        let caller: Vec<(u32, u32)> = after_head
            .iter()
            .copied()
            .filter(|piece| *piece != timer)
            .collect();
        assert_eq!(
            caller,
            [message, close],
            "round {round}: the caller's pieces are handed once each, in its order: {after_head:?}"
        );
        assert_eq!(
            ran.plane.most_inside.load(Ordering::SeqCst),
            1,
            "round {round}: two pieces were in the plane at once"
        );
        assert_eq!(
            client_view(&ran.side_items),
            [
                "head 101".to_owned(),
                format!("msg {TEXT} 1"),
                format!("msg {TEXT} 2"),
                format!("msg {TEXT} 3"),
                "end".to_owned(),
            ],
            "round {round}: each answer reached the caller before the next piece was handed: {after_head:?}"
        );
    }

    // The wake time passes while the plane is still answering the caller's message: the timer piece is
    // handed only once that answer is done, never beside it.
    let dwell = Duration::from_millis(200);
    let wake = busbar_plugin_sdk::host_side::host_vt::vt::mono() + 50_000_000;
    let mut session = Session::new(
        vec![says(TEXT, b"c")],
        vec![
            [commit(), vec![It::WakeAt(wake)]].concat(),
            vec![It::Msg(TEXT, b"answered")],
            [vec![It::Msg(TEXT, b"woken")], over()].concat(),
        ],
    );
    session.plane.dwell = Some(dwell);
    let ran = session.run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    let handed = ran.plane.handed();
    let order: Vec<(u32, u32)> = handed[1..]
        .iter()
        .map(|(from, _, flags, _)| (*from, *flags))
        .collect();
    assert_eq!(
        order,
        [(FROM_CLIENT, P_TEXT | P_FIN), (FROM_CORE, P_TIMER)],
        "the caller's message was waiting first, and the timer came after its answer"
    );
    let spans = ran.plane.spans.lock().unwrap().clone();
    let (message_in, message_out) = spans[1];
    let (timer_in, _) = spans[2];
    assert!(
        message_out.duration_since(message_in) >= dwell,
        "the plane held the caller's message for its dwell"
    );
    assert!(
        timer_in >= message_out,
        "the timer piece was handed while the caller's piece was still in the plane"
    );
    assert_eq!(ran.plane.most_inside.load(Ordering::SeqCst), 1);
    assert_eq!(
        client_view(&ran.side_items),
        [
            "head 101".to_owned(),
            format!("msg {TEXT} answered"),
            format!("msg {TEXT} woken"),
            "end".to_owned(),
        ]
    );
}

/// The closes the engine asked of the far end in one run: `true` = orderly.
fn closes(ran: &Ran) -> Vec<bool> {
    ran.wire.closes.lock().unwrap().clone()
}

#[test]
fn only_up_end_closes_the_far_end_in_order() {
    let ran = Session::new(
        vec![Step::Caller(ClientEvent::Closed)],
        vec![commit(), over()],
    )
    .run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert_eq!(
        closes(&ran),
        [true],
        "UP_END is the plane's orderly end: the far end is closed once, in order"
    );
}

#[test]
fn up_cut_closes_the_far_end_as_a_cut() {
    let ran = Session::new(
        vec![Step::Caller(ClientEvent::Closed)],
        vec![commit(), vec![It::UpCut, It::End, It::Finish]],
    )
    .run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert_eq!(
        closes(&ran),
        [false],
        "UP_CUT is not an orderly end: an open body is reset, never ended"
    );
}

#[test]
fn a_finish_without_up_end_closes_the_far_end_as_a_cut() {
    let ran = Session::new(
        vec![Step::Caller(ClientEvent::Closed)],
        vec![commit(), vec![It::End, It::Finish]],
    )
    .run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert_eq!(
        closes(&ran),
        [false],
        "only UP_END ends cleanly: a FINISH without it lets the far end go as a cut"
    );
}

#[test]
fn a_cut_beside_an_end_in_one_answer_is_a_cut() {
    let ran = Session::new(
        vec![Step::Caller(ClientEvent::Closed)],
        vec![commit(), vec![It::UpEnd, It::UpCut, It::End, It::Finish]],
    )
    .run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert_eq!(closes(&ran), [false], "a cut wins over an end");
}

/// P3 §2.6 (a bridging plane opens its caller with events of its own): the answer that commits
/// with RESPOND(101) may also carry MSG items. The caller gets the 101 first, then those messages in the
/// order the plane wrote them, and only then anything the relay hands on.
#[test]
fn the_messages_of_the_committing_answer_follow_the_101_in_the_order_written() {
    let ran = Session::new(
        vec![says(TEXT, b"c"), Step::Caller(ClientEvent::Closed)],
        vec![
            [
                commit(),
                vec![
                    It::Msg(TEXT, b"session.created"),
                    It::Msg(BINARY, &[7]),
                    It::Msg(TEXT, b"third"),
                ],
            ]
            .concat(),
            vec![It::Msg(TEXT, b"after")],
            over(),
        ],
    )
    .run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert_eq!(
        client_view(&ran.side_items),
        [
            "head 101".to_owned(),
            format!("msg {TEXT} session.created"),
            format!("msg {BINARY} \u{7}"),
            format!("msg {TEXT} third"),
            format!("msg {TEXT} after"),
            "end".to_owned(),
        ],
        "the committing answer's messages follow its 101, in the plane's order"
    );
    assert_eq!(
        ran.plane.handed()[1..],
        [
            (FROM_CLIENT, 0, P_TEXT | P_FIN, b"c".to_vec()),
            (FROM_CLIENT, 0, P_END, Vec::new()),
        ]
    );
}

/// P3 §2.6 (one WAKE_AT for two deadlines): a session holds one wake time, the plane's last
/// stated. A WAKE_AT replaces the one before it (an earlier deadline is armed over a later one), and the
/// plane re-arms on every P_TIMER for its next deadline. A replaced wake time never fires: there is no
/// second timer.
#[test]
fn one_wake_time_serves_two_deadlines_rearmed_on_each_timer_piece() {
    let start = Instant::now();
    let now = busbar_plugin_sdk::host_side::host_vt::vt::mono();
    let ms = |n: u64| now + n * 1_000_000;
    let (replaced, near, next) = (250, 50, 600);
    let ran = Session::new(
        vec![says(TEXT, b"c")],
        vec![
            [commit(), vec![It::WakeAt(ms(replaced))]].concat(),
            // The caller's message brings an earlier deadline: it replaces the wake time.
            vec![It::WakeAt(ms(near))],
            // The earlier deadline is due: the plane re-arms for its next one.
            vec![It::Msg(TEXT, b"near"), It::WakeAt(ms(next))],
            [vec![It::Msg(TEXT, b"next")], over()].concat(),
        ],
    )
    .run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    let handed = ran.plane.handed();
    let order: Vec<(u32, u32)> = handed[1..]
        .iter()
        .map(|(from, _, flags, _)| (*from, *flags))
        .collect();
    assert_eq!(
        order,
        [
            (FROM_CLIENT, P_TEXT | P_FIN),
            (FROM_CORE, P_TIMER),
            (FROM_CORE, P_TIMER)
        ],
        "one timer piece per deadline the plane armed last"
    );
    let spans = ran.plane.spans.lock().unwrap().clone();
    let first = spans[2].0.duration_since(start);
    let second = spans[3].0.duration_since(start);
    assert!(
        first >= Duration::from_millis(near) && first < Duration::from_millis(replaced),
        "the earlier deadline fired first and the replaced one did not: {first:?}"
    );
    assert!(
        second >= Duration::from_millis(next),
        "the re-armed deadline fired at its time, not at the replaced one: {second:?}"
    );
    assert_eq!(
        client_view(&ran.side_items),
        [
            "head 101".to_owned(),
            format!("msg {TEXT} near"),
            format!("msg {TEXT} next"),
            "end".to_owned(),
        ]
    );
}

/// SESSION-BUDGET-CUT-S2: core ends a held unit with a reason. A message session whose unit is over its
/// spend ceiling, on a plane that states D_ENDING, hands the plane `piece(FROM_CORE, 0, P_ENDING,
/// EndingRec { reason: END_BUDGET_EXHAUSTED })` once; the plane's last message reaches the caller in its
/// dialect, and only then does the session end, refused `R_BUDGET`.
#[test]
fn a_cut_session_hands_its_plane_the_reason_and_writes_its_last_message_before_the_end() {
    let mut session = Session::new(
        vec![],
        vec![
            [commit(), vec![It::UpMsg(TEXT, b"after budget")]].concat(),
            vec![It::Msg(TEXT, b"budget exhausted")],
        ],
    );
    session.plane.ending = true;
    session.cut = true;
    let ran = session.run();
    assert!(
        matches!(
            ran.result,
            Err(SessionError::CoreRefused(code)) if code == busbar_plugin_sdk::fail::refused::R_BUDGET
        ),
        "the session ends refused for budget: {:?}",
        ran.result
    );
    assert!(
        ran.wire.written().is_empty(),
        "nothing more goes to the provider"
    );
    let mut reason = vec![0u8; 16];
    reason[..4].copy_from_slice(&busbar_plugin_sdk::plane::END_BUDGET_EXHAUSTED.to_le_bytes());
    let handed = ran.plane.handed();
    assert_eq!(
        handed.last(),
        Some(&(FROM_CORE, 0, busbar_plugin_sdk::plane::P_ENDING, reason)),
        "the plane is told why core ends the unit, last"
    );
    assert_eq!(
        handed
            .iter()
            .filter(|h| h.2 == busbar_plugin_sdk::plane::P_ENDING)
            .count(),
        1,
        "once"
    );
    assert_eq!(
        client_view(&ran.side_items),
        [
            "head 101".to_owned(),
            format!("msg {TEXT} budget exhausted")
        ],
        "the plane's last message is written before the end"
    );
}

/// A plane that does not state D_ENDING is never sent P_ENDING: the cut session ends refused `R_BUDGET`
/// with no last message, exactly as before.
#[test]
fn a_cut_session_on_a_plane_without_d_ending_ends_with_no_last_message() {
    let mut session = Session::new(vec![], vec![commit()]);
    session.cut = true;
    let ran = session.run();
    assert!(
        matches!(
            ran.result,
            Err(SessionError::CoreRefused(code)) if code == busbar_plugin_sdk::fail::refused::R_BUDGET
        ),
        "the session ends refused for budget: {:?}",
        ran.result
    );
    assert!(
        ran.plane
            .handed()
            .iter()
            .all(|h| h.2 != busbar_plugin_sdk::plane::P_ENDING),
        "no P_ENDING is sent"
    );
    assert_eq!(client_view(&ran.side_items), ["head 101"]);
}

/// SESSION-BUDGET-CUT-S1-S1-S1: a finishing session is still bounded by its limit. At the limit the engine
/// cuts the caller; a plane that states D_ENDING is handed `piece(FROM_CORE, 0, P_ENDING, EndingRec {
/// reason: END_DEADLINE })` once, instead of being told the caller is gone, and its last message reaches
/// the caller before the cut stands.
#[test]
fn a_session_at_its_limit_hands_its_plane_the_deadline_and_writes_its_last_message_before_the_cut()
{
    let mut session = Session::new(vec![], vec![commit(), vec![It::Msg(TEXT, b"time is up")]]);
    session.plane.ending = true;
    *session.script.until.lock().unwrap() = Some(tokio::time::Instant::now());
    let ran = session.run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    let mut reason = vec![0u8; 16];
    reason[..4].copy_from_slice(&busbar_plugin_sdk::plane::END_DEADLINE.to_le_bytes());
    let handed = ran.plane.handed();
    assert_eq!(
        handed.last(),
        Some(&(FROM_CORE, 0, busbar_plugin_sdk::plane::P_ENDING, reason)),
        "the plane is told why core ends the unit, last"
    );
    assert_eq!(
        handed
            .iter()
            .filter(|h| h.2 == busbar_plugin_sdk::plane::P_ENDING)
            .count(),
        1,
        "once"
    );
    assert!(
        handed.iter().all(|h| h.2 != P_CLIENT_GONE),
        "nothing else is called on the session but its end"
    );
    assert_eq!(
        client_view(&ran.side_items),
        ["head 101".to_owned(), format!("msg {TEXT} time is up")],
        "the plane's last message is written before the cut"
    );
}

/// A plane that does not state D_ENDING is never sent P_ENDING at the limit: it is told the caller is
/// gone, and nothing more is written, exactly as before.
#[test]
fn a_session_at_its_limit_on_a_plane_without_d_ending_is_told_the_caller_is_gone() {
    let session = Session::new(vec![], vec![commit(), vec![It::Msg(TEXT, b"late")]]);
    *session.script.until.lock().unwrap() = Some(tokio::time::Instant::now());
    let ran = session.run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    let handed = ran.plane.handed();
    assert_eq!(
        handed.last().map(|h| (h.0, h.2)),
        Some((FROM_CORE, P_CLIENT_GONE))
    );
    assert!(handed
        .iter()
        .all(|h| h.2 != busbar_plugin_sdk::plane::P_ENDING));
    assert_eq!(client_view(&ran.side_items), ["head 101"]);
}

/// The EndingRec core hands a plane it ends for an output gate's refusal (END_POLICY_BLOCKED).
fn policy_blocked() -> Handed {
    let mut reason = vec![0u8; 16];
    reason[..4].copy_from_slice(&busbar_plugin_sdk::plane::END_POLICY_BLOCKED.to_le_bytes());
    (FROM_CORE, 0, busbar_plugin_sdk::plane::P_ENDING, reason)
}

fn ended_policy_blocked(ran: &Ran) {
    assert!(
        matches!(
            ran.result,
            Err(SessionError::CoreRefused(code)) if code == busbar_plugin_sdk::fail::refused::R_POLICY
        ),
        "the session ends with the gate's refusal: {:?}",
        ran.result
    );
    let handed = ran.plane.handed();
    assert_eq!(
        handed.last(),
        Some(&policy_blocked()),
        "the plane is told, last, that core ends the session policy blocked"
    );
    assert_eq!(
        handed
            .iter()
            .filter(|h| h.2 == busbar_plugin_sdk::plane::P_ENDING)
            .count(),
        1,
        "once"
    );
    assert!(
        ran.wire.closed.load(Ordering::SeqCst) >= 1,
        "the far end is let go"
    );
}

/// OUTPUT-GATE-SESSIONS: a transcript an output gate rejects never reaches the caller. The session ends
/// policy blocked through the end-with-reason signal (`P_ENDING`, END_POLICY_BLOCKED); the plane's last
/// message passes the same gate before it is written, no later caller message is relayed, and the usage the
/// plane stated with the rejected answer is kept for the bill.
#[test]
fn a_rejected_transcript_ends_the_session_policy_blocked_and_no_later_message_is_relayed() {
    let mut session = Session::new(
        vec![says(TEXT, b"hi"), says(TEXT, b"later")],
        vec![
            commit(),
            vec![
                It::Msg(TEXT, b"transcript: bad words"),
                It::Output(b"transcript bad words"),
                It::Usage("text_tokens_in", 7),
            ],
            vec![
                It::Msg(TEXT, b"session ended"),
                It::Output(b"session ended"),
            ],
        ],
    );
    session.plane.ending = true;
    let gate = Gate::rejecting(b"bad");
    session.gate = Some(Arc::clone(&gate));
    let ran = session.run();
    ended_policy_blocked(&ran);
    assert_eq!(
        client_view(&ran.side_items),
        ["head 101".to_owned(), format!("msg {TEXT} session ended")],
        "the rejected transcript is dropped; the allowed last message is written"
    );
    assert!(
        ran.plane.handed().iter().all(|h| h.3 != b"later"),
        "no caller message after the block is relayed"
    );
    assert_eq!(
        gate.screened(),
        [
            Some(b"transcript bad words".to_vec()),
            Some(b"session ended".to_vec())
        ]
    );
    assert!(
        ran.usage
            .contains(&("text_tokens_in".to_owned(), 7_000_000)),
        "the far end's usage is settled: {:?}",
        ran.usage
    );
}

/// OUTPUT-GATE-SESSIONS: a tool call is held until its gate answers. Rejected, it never reaches the caller
/// and the session ends policy blocked.
#[test]
fn a_rejected_tool_call_never_reaches_the_caller_and_the_session_ends_policy_blocked() {
    let mut session = Session::new(
        vec![answers(TEXT, b"{\"type\":\"function_call\"}")],
        vec![
            commit(),
            vec![
                It::Msg(TEXT, b"{\"call\":\"delete_all\"}"),
                It::Output(b"tool_call delete_all"),
            ],
        ],
    );
    session.plane.ending = true;
    let gate = Gate::rejecting(b"delete_all");
    session.gate = Some(Arc::clone(&gate));
    let ran = session.run();
    ended_policy_blocked(&ran);
    assert_eq!(
        client_view(&ran.side_items),
        ["head 101"],
        "the tool call never reaches the caller"
    );
    assert_eq!(gate.screened(), [Some(b"tool_call delete_all".to_vec())]);
}

/// OUTPUT-GATE-SESSIONS: an output gate that times out refuses (fail closed): the session ends policy
/// blocked, and the plane's last message, which the same gate cannot screen either, is dropped.
#[test]
fn a_gate_that_times_out_ends_the_session_fail_closed() {
    let mut session = Session::new(
        vec![says(TEXT, b"hi")],
        vec![
            commit(),
            vec![It::Msg(TEXT, b"fine words"), It::Output(b"fine words")],
            vec![
                It::Msg(TEXT, b"session ended"),
                It::Output(b"session ended"),
            ],
        ],
    );
    session.plane.ending = true;
    let gate = Gate::timing_out();
    session.gate = Some(Arc::clone(&gate));
    let ran = session.run();
    ended_policy_blocked(&ran);
    assert_eq!(client_view(&ran.side_items), ["head 101"]);
    assert_eq!(
        gate.screened().len(),
        2,
        "the message, then the last message"
    );
}

/// OUTPUT-GATE-SESSIONS: a session whose selection holds no output gate relays exactly as before: every
/// message goes out as the plane wrote it, nothing is screened, and its plane is never told it is blocked.
#[test]
fn a_session_with_no_gate_relays_every_message_and_is_never_blocked() {
    let session = Session::new(
        vec![says(TEXT, b"hi")],
        vec![
            commit(),
            vec![
                It::Msg(TEXT, b"transcript: bad words"),
                It::Output(b"transcript bad words"),
                It::UpEnd,
                It::End,
                It::Finish,
            ],
        ],
    );
    let ran = session.run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert_eq!(
        client_view(&ran.side_items),
        [
            "head 101".to_owned(),
            format!("msg {TEXT} transcript: bad words"),
            "end".to_owned(),
        ]
    );
    assert!(
        ran.plane
            .handed()
            .iter()
            .all(|h| h.2 != busbar_plugin_sdk::plane::P_ENDING),
        "no P_ENDING is sent"
    );
}

/// SESSION-DRAIN-S2: the engine drains. A held session on a plane that states D_ENDING is handed
/// `piece(FROM_CORE, 0, P_ENDING, EndingRec { reason: END_DRAINING })` once, its last message reaches the
/// caller, the caller's side is told the end is the restart's (CR_DRAIN, written by the connection) and the
/// drain notice is answered, so the connection closes only after that last message.
#[test]
fn a_draining_engine_hands_a_held_sessions_plane_the_reason_and_answers_after_its_last_message() {
    let (notice, mut answered) = DrainNotice::new();
    let mut session = Session::new(
        vec![
            Step::Caller(ClientEvent::Draining(notice)),
            Step::Far(Ok(None)),
        ],
        vec![
            commit(),
            vec![It::Msg(TEXT, b"restarting")],
            vec![It::End, It::Finish],
        ],
    );
    session.plane.ending = true;
    let ran = session.run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    let mut reason = vec![0u8; std::mem::size_of::<busbar_plugin_sdk::plane::EndingRec>()];
    reason[..4].copy_from_slice(&busbar_plugin_sdk::plane::END_DRAINING.to_le_bytes());
    let handed = ran.plane.handed();
    assert_eq!(
        handed
            .iter()
            .filter(|h| h.2 == busbar_plugin_sdk::plane::P_ENDING)
            .collect::<Vec<_>>(),
        [&(FROM_CORE, 0, busbar_plugin_sdk::plane::P_ENDING, reason)],
        "the plane is told once that core ends the unit for a drain"
    );
    assert_eq!(
        client_view(&ran.side_items)[..2],
        ["head 101".to_owned(), format!("msg {TEXT} restarting")],
        "the plane's last message is handed out for the caller"
    );
    assert_eq!(
        ran.endings,
        [Ending::Draining],
        "the caller's close is the restart's"
    );
    assert_eq!(answered.try_recv(), Ok(()), "the drain notice is answered");
}

/// A plane that does not state D_ENDING is never sent P_ENDING on a drain: the notice is answered at once
/// and the connection closes the caller's side as a restart.
#[test]
fn a_draining_engine_answers_at_once_for_a_plane_without_d_ending() {
    let (notice, mut answered) = DrainNotice::new();
    let ran = Session::new(
        vec![
            Step::Caller(ClientEvent::Draining(notice)),
            Step::Far(Ok(None)),
        ],
        vec![commit(), vec![It::End, It::Finish]],
    )
    .run();
    assert!(ran.result.is_ok(), "{:?}", ran.result);
    assert!(
        ran.plane
            .handed()
            .iter()
            .all(|h| h.2 != busbar_plugin_sdk::plane::P_ENDING),
        "no P_ENDING is sent"
    );
    assert_eq!(ran.endings, [Ending::Draining]);
    assert_eq!(answered.try_recv(), Ok(()), "the drain notice is answered");
}

/// OUTPUT-GATE-COVERAGE (pm/OUTPUT-GATE-DESIGN.md sections 3, 4, fail closed): on a unit whose selection holds an
/// output gate, a message the plane hands the caller in the relay (`apply`) is content like an upstream's: it
/// reaches the caller only through its output gates. One the plane stated no OUTPUT for is refused, never handed
/// on, and the session ends with the refusal.
#[test]
fn gated_unit_duplex_message_without_output_never_reaches_the_caller() {
    use crate::plane_driver::port_upstream::tests::Gated;
    let plane = Plane::default();
    pieces(&plane, vec![commit(), vec![It::Msg(TEXT, b"yo")], over()]);
    let script = Script::of(vec![
        answers(TEXT, b"yo"),
        Step::Caller(ClientEvent::Closed),
    ]);
    let caller = Side::new(&script);
    let mut far = Far::new(&script, vec![Ok(101)]);
    let gate = Gated::new(
        Some(&caller as &dyn ClientSink),
        crate::config::DEFAULT_OUTPUT_WINDOW_BYTES,
    );
    let mut members = walk(&["a"]);
    let result = {
        let (mut task, _first) = Task::begin(&plane, &req(), b"", &gate).unwrap();
        finish(run_attempts(
            &mut task,
            &Wants::default(),
            "duplex-proto",
            "model",
            &mut members,
            &mut far,
            &Resolver::new(&NoIntents, None),
            &gate,
            &NoAudits,
        ))
    };
    assert!(
        plane
            .handed()
            .contains(&(FROM_UPSTREAM, 0, P_TEXT | P_FIN, b"yo".to_vec())),
        "the far end's message reached the plane"
    );
    let items = caller.items();
    assert!(
        !items
            .iter()
            .any(|item| matches!(item, ToClient::Msg { .. })),
        "a refused message never reaches the caller: {:?}",
        client_view(&items)
    );
    assert!(
        gate.screened() == [None],
        "the message went to the gate, with no document stated: {:?}",
        gate.screened()
    );
    assert!(
        matches!(result, Err(SessionError::HookRefused(_))),
        "the refused message ends the session with the refusal: {result:?}"
    );
}

#[test]
fn ending_record_carries_an_additive_drain_window_tail() {
    let script = Script::of(vec![]);
    let plane = Plane {
        ending: true,
        ..Plane::default()
    };
    let caller = Side::new(&script);
    let fx = Fx::new(&caller);
    let (mut task, _) = Task::begin(&plane, &req(), b"", &fx).unwrap();
    let _ = task.ending(busbar_plugin_sdk::plane::END_DEADLINE, &fx);
    let mut expected = vec![0u8; 16];
    expected[..4].copy_from_slice(&busbar_plugin_sdk::plane::END_DEADLINE.to_le_bytes());
    assert_eq!(
        std::mem::size_of::<busbar_plugin_sdk::plane::EndingRec>(),
        16
    );
    assert_eq!(
        plane.handed(),
        vec![(FROM_CORE, 0, busbar_plugin_sdk::plane::P_ENDING, expected)]
    );
}

#[tokio::test]
async fn continuously_ready_caller_and_far_end_take_turns() {
    use super::{next_stream_event, Event};
    let mut prefer_far = false;
    for caller_turn in [true, false, true, false] {
        let event = next_stream_event(
            &mut prefer_far,
            std::future::ready(Event::Client(ClientEvent::Closed)),
            std::future::ready(Event::Up(Ok(None))),
        )
        .await;
        assert_eq!(matches!(event, Event::Client(_)), caller_turn);
    }
}

/// C9-T3 CARRIER-END-ONCE: every way a committed session ends lets its far end's carrier go at most once:
/// exactly once where the engine ends it (the plane's UP_END, a FINISH, the caller gone, a plane call that
/// failed, a breach, a budget cut, the limit, a drain, an output gate's refusal), never where the far end
/// ended or failed by itself. Counted on the rig's wire (`Wire::closes`), one carrier per session.
#[test]
fn every_end_of_a_session_ends_its_carrier_once() {
    let mut cases: Vec<(&str, Ran, usize)> = vec![
        (
            "the plane's UP_END",
            Session::new(
                vec![Step::Caller(ClientEvent::Closed)],
                vec![commit(), over()],
            )
            .run(),
            1,
        ),
        (
            "a FINISH without UP_END",
            Session::new(
                vec![Step::Caller(ClientEvent::Closed)],
                vec![commit(), vec![It::End, It::Finish]],
            )
            .run(),
            1,
        ),
        (
            "the far end closed",
            Session::new(
                vec![answers(TEXT, b"bye"), Step::Far(Ok(None))],
                vec![
                    commit(),
                    vec![It::Msg(TEXT, b"bye")],
                    vec![It::End, It::Finish],
                ],
            )
            .run(),
            0,
        ),
        (
            "the far end failed",
            Session::new(
                vec![Step::Far(Err(SendFailed))],
                vec![commit(), vec![It::End, It::Finish]],
            )
            .run(),
            0,
        ),
        (
            "the caller is gone",
            Session::new(
                vec![says(TEXT, b"a"), Step::Caller(ClientEvent::Gone)],
                vec![commit(), vec![It::UpMsg(TEXT, b"a")], over()],
            )
            .run(),
            1,
        ),
    ];
    let mut failing = Session::new(
        vec![says(TEXT, b"a"), says(TEXT, b"b")],
        vec![commit(), vec![It::UpMsg(TEXT, b"a")]],
    );
    failing.plane.fails_at = Some(2);
    cases.push(("a plane call failed", failing.run(), 1));
    cases.push((
        "the plane's breach",
        Session::new(
            vec![says(TEXT, b"a")],
            vec![commit(), vec![It::UpBody(b"not a message")]],
        )
        .run(),
        1,
    ));
    let mut cut = Session::new(vec![], vec![commit()]);
    cut.cut = true;
    cases.push(("a budget cut", cut.run(), 1));
    let limited = Session::new(vec![], vec![commit(), vec![It::Msg(TEXT, b"late")]]);
    *limited.script.until.lock().unwrap() = Some(tokio::time::Instant::now());
    cases.push(("the session's limit", limited.run(), 1));
    let (notice, _answered) = DrainNotice::new();
    cases.push((
        "a drain",
        Session::new(
            vec![
                Step::Caller(ClientEvent::Draining(notice)),
                Step::Far(Ok(None)),
            ],
            vec![commit(), vec![It::End, It::Finish]],
        )
        .run(),
        1,
    ));
    let mut gated = Session::new(
        vec![says(TEXT, b"hi")],
        vec![
            commit(),
            vec![
                It::Msg(TEXT, b"transcript: bad words"),
                It::Output(b"transcript bad words"),
            ],
        ],
    );
    gated.gate = Some(Gate::rejecting(b"bad"));
    cases.push(("an output gate's refusal", gated.run(), 1));
    for (case, ran, ends) in &cases {
        assert_eq!(
            closes(ran).len(),
            *ends,
            "{case}: the carrier is ended {ends} time(s), never twice: {:?}",
            closes(ran)
        );
        assert_eq!(
            ran.wire.closed.load(Ordering::SeqCst),
            *ends,
            "{case}: one count per close"
        );
    }
}

/// DESIGN-RULING EMIT-AFTER-WRITES (reviewers 2A-move + 2A-sec, 07:38, c3): the relay never applies a
/// write, so a relayed answer that states one has its EMITs settled at once as not written: they drop,
/// and an EMIT of a later answer still leaves (the session's EMITs never freeze behind it).
#[test]
fn a_relayed_writing_answers_emits_drop_and_a_later_emit_still_leaves() {
    let ran = Session::new(
        vec![
            says(TEXT, b"hi"),
            answers(TEXT, b"yo"),
            Step::Caller(ClientEvent::Closed),
        ],
        vec![
            [commit(), vec![It::UpMsg(TEXT, b"lock")]].concat(),
            vec![It::Store(b"k"), It::Emit(b"a"), It::UpMsg(TEXT, b"hi")],
            vec![It::Emit(b"b"), It::Msg(TEXT, b"yo")],
            over(),
        ],
    )
    .run();
    assert!(
        matches!(&ran.result, Ok(Attempted::Served { .. })),
        "{:?}",
        ran.result
    );
    assert_eq!(ran.emitted, [b"b".to_vec()]);
}

/// C-45: one upgrade session driven whole (`run_session`) on `rig`'s money. Whether its plane ended in order.
async fn driven<M: Members, S: UpSend>(
    rig: &SessionMoney,
    script: &Script,
    answers: Vec<Vec<It>>,
    members: &mut M,
    send: &mut S,
) -> bool {
    use crate::plane_driver::port_serve::{run_session, Drive};
    let plane = Plane::default();
    pieces(&plane, answers);
    let caller = Side::new(script);
    let fx = Fx::new(&caller);
    let books = rig.books();
    let ran = Box::pin(run_session(
        &plane,
        &req(),
        b"",
        Drive {
            resolver: &Resolver::new(&NoIntents, None).with_books(&books),
            members: Some(members),
            send: Some(send),
            protocol: "duplex-proto",
            refusals: &crate::refusal::CoreRefusals::new(),
            effects: &fx,
            books: &books,
            carrier: None,
        },
    ))
    .await;
    ran.is_ok()
}

/// C-45: what the key is charged, in cents, for one upgrade session whose far end answers `handshake` and
/// then plays `steps`: the same on both of core's terminals ([`SessionMoney::new`]).
async fn charged(
    handshake: u16,
    steps: Vec<Step>,
    answers: Vec<Vec<It>>,
    close_code: Option<u32>,
) -> i64 {
    let wire = || Wire {
        close_code,
        ..Wire::default()
    };
    charged_on(handshake, steps, answers, wire).await
}

/// [`charged`], over a far end shaped as `wire` says.
async fn charged_on(
    handshake: u16,
    steps: Vec<Step>,
    answers: Vec<Vec<It>>,
    wire: impl Fn() -> Wire,
) -> i64 {
    let mut spent = Vec::new();
    for native in [false, true] {
        let rig = SessionMoney::new(native).await;
        let script = Script::of(steps.clone());
        let mut far = Far::new(&script, vec![Ok(handshake)]);
        far.wire = Arc::new(wire());
        let ended = driven(&rig, &script, answers.clone(), &mut walk(&["a"]), &mut far).await;
        let accepted = handshake == 101;
        assert!(ended || !accepted, "the plane ended its session in order");
        spent.push(rig.settle(if accepted { 101 } else { 502 }).await);
    }
    assert_eq!(spent[0], spent[1], "both terminals charge the same");
    spent[0]
}

/// The answer that accepts the session: its 101, and the session fee its plane owes from here.
fn accept() -> Vec<It> {
    [commit(), vec![It::Usage(PER_SESSION, 1)]].concat()
}

fn far_fails() -> Step {
    Step::Far(Err(SendFailed))
}

/// C-45, the whole rule of an accepted session's fee. (a) The far end fails (its connection breaks, or it closes
/// with a code of its own fault) before any metered unit was recorded: the hold is released and the key is
/// charged nothing. Every other end settles as before: (b) a metered unit was recorded first, beside the fee or
/// after it; (c) the session did not fail, its caller had ended it, or the close code is one a caller's own input
/// can provoke (the far end's raw code is judged, so one no endpoint may send, 1005, is not "no code"); (d) it
/// was refused before it was accepted.
#[tokio::test]
async fn a_session_whose_far_end_fails_before_any_metered_unit_releases_its_hold() {
    const FEE: i64 = SessionMoney::FEE;
    const BOTH: i64 = SessionMoney::FEE + SessionMoney::SEVENTY_TOKENS;
    let over = || vec![It::End, It::Finish];
    let closed = || Step::Caller(ClientEvent::Closed);
    let gone = || Step::Caller(ClientEvent::Gone);
    let seventy = || It::Usage("text_tokens_in", 70);

    for code in [1001, 1002, 1006, 1011, 1012, 1013, 1014]
        .map(Some)
        .into_iter()
        .chain([None])
    {
        let spent = charged(101, vec![far_fails()], vec![accept(), over()], code).await;
        assert_eq!(spent, 0, "(a) close code {code:?}: nothing is charged");
    }

    let recorded = vec![accept(), vec![It::Msg(TEXT, b"yo"), seventy()], over()];
    let steps = vec![answers(TEXT, b"yo"), far_fails()];
    let spent = charged(101, steps, recorded, None).await;
    assert_eq!(spent, BOTH, "(b) a metered unit after the fee");
    let beside = vec![[accept(), vec![seventy()]].concat(), over()];
    let spent = charged(101, vec![far_fails()], beside, None).await;
    assert_eq!(spent, BOTH, "(b) a metered unit stated with the fee");

    for code in [1000, 1003, 1005, 1007, 1008, 1009, 3000, 4000, 4999] {
        let spent = charged(101, vec![far_fails()], vec![accept(), over()], Some(code)).await;
        assert_eq!(spent, FEE, "(c) close code {code}");
        // The plane was still sending when the far end closed: the code decides all the same.
        let sending = vec![accept(), vec![It::UpMsg(TEXT, b"more")], over()];
        let steps = vec![says(TEXT, b"more"), far_fails()];
        let spent = charged(101, steps, sending, Some(code)).await;
        assert_eq!(spent, FEE, "(c) close code {code}, met while sending");
    }
    let spent = charged(101, vec![Step::Far(Ok(None))], vec![accept(), over()], None).await;
    assert_eq!(spent, FEE, "(c) the far end ended in order");
    let spent = charged(101, vec![gone()], vec![accept(), over()], None).await;
    assert_eq!(spent, FEE, "(c) the caller went away");
    let script = vec![accept(), Vec::new(), over()];
    let spent = charged(101, vec![closed(), far_fails()], script, None).await;
    assert_eq!(spent, FEE, "(c) the caller closed first");

    let refused = vec![It::Attempt(ATT_RETRY, FC_SERVER)];
    let spent = charged(503, Vec::new(), vec![refused], None).await;
    assert_eq!(spent, 0, "(d) refused before it was accepted");

    // (c) again: its answer ended in order on an open request body; only a later message finds it gone.
    let steps = vec![Step::Far(Ok(None)), says(TEXT, b"more")];
    let sending = vec![It::UpMsg(TEXT, b"more")];
    let script = vec![accept(), Vec::new(), sending, over()];
    let wire = || Wire {
        open_body: true,
        takes: Some(0),
        ..Wire::default()
    };
    let spent = charged_on(101, steps, script, wire).await;
    assert_eq!(
        spent, FEE,
        "(c) a write failed after the far end ended in order"
    );
}

/// C-45 (a): the hold is decided when the far end fails. Usage the plane states only after it (a
/// session's whole duration, stated with its last word) does not bring the fee back; it bills as
/// every accepted count does (P087B).
#[tokio::test]
async fn usage_stated_after_the_far_end_failed_does_not_bring_the_fee_back() {
    let spent = charged(
        101,
        vec![far_fails()],
        vec![
            accept(),
            vec![It::Usage("text_tokens_in", 70), It::End, It::Finish],
        ],
        None,
    )
    .await;
    assert_eq!(
        spent,
        SessionMoney::SEVENTY_TOKENS,
        "the stated usage, and no fee"
    );
}

/// C-45: over the real egress, a far end whose connection breaks, met by a read or by a write, gives the fee
/// back. One core itself gave up on keeps it: core's own time limit on a read or a write, a message core's
/// transport refuses to send, and a message core's signing refuses or never answers.
#[tokio::test]
async fn a_broken_far_end_gives_the_fee_back_and_cores_own_failure_keeps_it() {
    use crate::plane_driver::far_end::tests::{message_session, Ends};
    use crate::plane_driver::port_egress::{EgressWalk, MemberTarget};
    use crate::plane_driver::request_admission::RequestMemberSetReceipt;
    use crate::plane_driver::UnitRoute;
    use busbar_contract::caps::{Pass, Route};

    for (ends, charged) in [
        (Ends::Breaks, 0),
        (Ends::WriteBreaks, 0),
        (Ends::Silent, SessionMoney::FEE),
        (Ends::WriteStalls, SessionMoney::FEE),
        (Ends::MessageRefused, SessionMoney::FEE),
        (Ends::SigningRefused, SessionMoney::FEE),
        (Ends::SigningStalls, SessionMoney::FEE),
    ] {
        let egress = message_session(ends);
        let kernel = crate::teller::Kernel::new();
        let token: Pass<Route> = Pass::mint(kernel.seal());
        let make = |_: &Wants, _: Option<&RequestMemberSetReceipt>| {
            egress.unit(UnitRoute {
                member_set: "p".into(),
                wants_stream: true,
                ..UnitRoute::default()
            })
        };
        let targets = |_: &str, _: &str| -> Option<MemberTarget> { Some(MemberTarget::bare()) };
        let verify = crate::plane_driver::verify_step::SeatVerify::new(None, "p");
        let walk = EgressWalk::new(&make, &token, &targets, &verify);
        let rig = SessionMoney::new(true).await;
        let script = Script::of(Vec::new());
        let sending = [accept(), vec![It::UpMsg(TEXT, b"hello")]].concat();
        let ended = driven(
            &rig,
            &script,
            vec![sending, vec![It::End, It::Finish]],
            &mut walk.members(),
            &mut walk.sender(),
        )
        .await;
        assert!(ended, "{ends:?}: the plane ended in order");
        assert_eq!(rig.settle(101).await, charged, "{ends:?}");
    }
}
