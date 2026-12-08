// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE MESSAGE SESSION AFTER AN UPGRADE (IF §8.6 MSG, UP_MSG; §12.27 steps 4 and 5; owner decision 18).
//!
//! An upgrade request is an ordinary forwarded session until its plane commits: the plane answers its
//! `request` with FORWARD, core walks the members and dials the member's message transport ride, and the far end's
//! handshake answer is fed back as `piece(FROM_UPSTREAM, P_HEAD)`. A far end that refuses the handshake is
//! an attempt verdict like any other (the walk moves on, or ends exhausted with an ordinary HTTP answer).
//! Only an answer that carries RESPOND(101) commits: the caller gets its 101 and, from that answer on, this
//! file relays ([`relay`]).
//!
//! The relay never carries a frame from one socket to the other by itself. Every message goes through the
//! plane, which is what meters it:
//!
//! * a caller's message is `piece(FROM_CLIENT, 0, P_TEXT | P_BINARY [| P_FIN])`;
//! * a far end's message is `piece(FROM_UPSTREAM, 0, P_TEXT | P_BINARY [| P_FIN])`;
//! * the plane's MSG items go to the caller, its UP_MSG items to the far end, in the order it wrote them;
//! * the plane's WAKE_AT is answered with `piece(FROM_CORE, 0, P_TIMER)`;
//! * the caller's close is `piece(FROM_CLIENT, 0, P_END)`, a caller that went away without closing is
//!   `piece(FROM_CORE, 0, P_CLIENT_GONE)`, the far end's close is `piece(FROM_UPSTREAM, 0, P_END)` and a
//!   far end that failed is `piece(FROM_UPSTREAM, 0, P_ERROR)` with one REFUSAL (502).
//!
//! KIND AND CLOSE CODE. A far end's message is handed to the plane as the kind the far end's transport
//! stated for it, every fragment included (`UpMessage::flags`, from the connection table's
//! `PollConns::message_text`); only a piece no kind was stated for is handed on as bytes. A far end that
//! ended with a close code of its own has that code written to the caller where RFC 6455 section 7.4 lets
//! an endpoint send it ([`caller_close_code`], [`Ending::UpstreamClosed`]); every other code, and a failure
//! with none, is the failure's close ([`Ending::UpstreamFailed`]).
//!
//! MONEY. The unit was opened and its money admitted before the plane's FORWARD was walked (the pending
//! admission of the request, exactly as for a data request), so nothing here admits anything. Every answer's
//! USAGE is the session's running total ([`Task::usage`]); it is shown to the effects after every answer
//! ([`Effects::observed_usage`]), so a unit cut at any point settles on what was stated up to then. The relay
//! returns on EVERY exit: the plane's FINISH, both sides closed, the caller gone, a plane call that failed.
//! Its caller ([`super::port_upstream::run_attempts`] under [`super::port_serve`]) then ends the session and
//! books it, on the error path too.
//!
//! What the relay refuses: a message for the far end after the far end closed is dropped (the session is
//! ending); UP_BODY on a message exchange is the plane's breach ([`Violation::BadRecords`]).

use std::collections::VecDeque;
use std::pin::Pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Waker};
use std::time::Duration;

use tokio::sync::mpsc;

use busbar_plugin_sdk::fail::refused::R_NO_ROUTE;
use busbar_plugin_sdk::plane::{
    FROM_CLIENT, FROM_CORE, FROM_UPSTREAM, MSG_BINARY, MSG_FIN, MSG_TEXT, P_BINARY, P_CLIENT_GONE,
    P_END, P_ERROR, P_FIN, P_TEXT, P_TIMER,
};
use busbar_plugin_sdk::records::Reply;
use busbar_ports::codec::plane::encode_refusal;

use super::port_money::AuditRow;
use super::port_serve::Books;
use super::port_session::{
    hand_out, policy_end, screen_out, Answer, Calls, Effects, OutputWindow, SessionError, Task,
    ToClient, Violation,
};
use super::port_upstream::{SendFailed, UpChunks};

/// The status that commits an upgrade (RFC 6455 section 4.2.2): the transport codec's own.
pub use busbar_plugin_sdk::host_side::codec::transport::SWITCHING_PROTOCOLS;

/// The text of the REFUSAL a far end that failed mid-session is told to the plane with.
const UPSTREAM_FAILED: &str = "the upstream failed before the session ended";

/// What the caller's side of an upgraded session hands the relay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientEvent {
    /// One piece of a message: `flags` are the transport's `MSG_TEXT` or `MSG_BINARY` on every piece of the
    /// message and `MSG_FIN` on its last.
    Message { flags: u32, bytes: bytes::Bytes },
    /// The caller closed the session in order (its close frame arrived).
    Closed,
    /// The caller is gone without closing: its connection dropped, it reset the stream, or the engine cut it.
    Gone,
    /// The engine is draining (SESSION-DRAIN): the session ends as a restart. Its plane (D_ENDING) is told
    /// why (`P_ENDING`, END_DRAINING) and its last messages are handed out; then the notice is answered and
    /// the caller's side is the connection's to close (CR_DRAIN, close code 1012).
    Draining(DrainNotice),
}

/// The answer to a drain notice: fired once the plane's last messages for the drain were handed out. Its
/// receiver also wakes when the notice is let go unanswered (the plane session was already over).
#[derive(Debug, Clone)]
pub struct DrainNotice(Arc<Mutex<Option<tokio::sync::oneshot::Sender<()>>>>);

impl DrainNotice {
    /// A notice and the receiver its answer (or its loss) reaches.
    #[must_use]
    pub fn new() -> (Self, tokio::sync::oneshot::Receiver<()>) {
        let (told, answered) = tokio::sync::oneshot::channel();
        (Self(Arc::new(Mutex::new(Some(told)))), answered)
    }

    /// The plane's last messages for the drain were handed out.
    pub fn answer(&self) {
        if let Some(told) = self.0.lock().unwrap_or_else(PoisonError::into_inner).take() {
            let _ = told.send(());
        }
    }
}

/// Every drain notice is the same event: what it carries is only the way back.
impl PartialEq for DrainNotice {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for DrainNotice {}

/// Why an upgraded session ends when the end is not the plane's own orderly one. The caller's side maps it
/// to the close it writes (a close code on a message transport).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ending {
    /// The far end failed (its connection, its deadline) after the 101, or closed with a code no endpoint
    /// may send ([`caller_close_code`]): the caller's close is the failure's (1011 on a message transport).
    UpstreamFailed,
    /// The far end closed with this code, and the protocol lets an endpoint send it
    /// ([`caller_close_code`] answered it): the caller's close carries the far end's own code.
    UpstreamClosed(u16),
    /// The engine is draining: the caller's close is the restart's (CR_DRAIN, close code 1012), written by
    /// the connection, not the plane's orderly end.
    Draining,
}

/// The close code the caller is written when the far end closed with `upstream` (the transport's own
/// number for the far end's close, [`UpChunks::close_code`]); `None` = that code is not written to anyone,
/// and the caller's close is the failure's ([`Ending::UpstreamFailed`]).
///
/// RFC 6455 section 7.4: a close frame may carry 1000..=1003 and 1007..=1011 (section 7.4.1), the two codes
/// registered since for an endpoint to send (1012 service restart, 1013 try again later), a registered code
/// 3000..=3999 or a private one 4000..=4999 (section 7.4.2). Never written: 1005 (no code was present),
/// 1006 (no close frame came) and 1015 (the TLS handshake failed), which section 7.4.1 says an endpoint
/// MUST NOT set in a close frame; 1004 (reserved); 1014 and 1016..=2999 (the protocol's own range, with no
/// meaning an endpoint may state); anything under 1000 or over 4999, which is no close code (the engine's
/// own stall cut among them).
#[must_use]
pub const fn caller_close_code(upstream: u32) -> Option<u16> {
    match upstream {
        1000..=1003 | 1007..=1013 | 3000..=4999 => {
            // The range is the proof the low two bytes carry the whole number.
            let [low, high, ..] = upstream.to_le_bytes();
            Some(u16::from_le_bytes([low, high]))
        }
        _ => None,
    }
}

/// C-45: whether the far end's raw close code (`None` = its connection broke) is its own fault, which releases an
/// unmetered session's fee. 1002 is a protocol fault: one the far end sent, or bad data from it that its transport found
/// (MAIN, 8 Dec). A closed list: a caller's own input can provoke every other code, so those keep it.
const fn far_end_fault(code: Option<u32>) -> bool {
    matches!(code, None | Some(1001 | 1002 | 1006 | 1011..=1014))
}

/// An upgraded session's limit, held by one side at a time: the caller's side of the session
/// ([`ClientMessages`]) until the connection's hand-over, then the connection's supervisor. One holder, so
/// the session is ended at its limit once and for one reason.
///
/// After the hand-over the supervisor's clock says when the limit passed ([`Self::reach`]); the caller's
/// side reads that as its cut at the limit, so the relay ends the session as at any limit (a D_ENDING plane
/// is told why, `P_ENDING` END_DEADLINE, and its last messages are written). When the session's answer has
/// nothing more to write ([`Self::over`]), the adopted driver drains its feed and ends the connection as timed out (CR_TIMEOUT).
pub struct SessionLimit(Mutex<LimitHold>);

/// What the two sides of a session know of its limit.
#[derive(Default)]
struct LimitHold {
    /// The limit while the caller's side holds it.
    until: Option<tokio::time::Instant>,
    /// The supervisor that holds the limit saw it pass.
    reached: bool,
    /// The caller's side waits for the caller, and so for the limit.
    caller: Option<Waker>,
    /// The session cut at the supervisor's limit has nothing more to write.
    over: bool,
    /// The response producer waits for that.
    supervisor: Option<Waker>,
}

/// `waiting` is woken by `cx`'s waker from here on.
fn keep(waiting: &mut Option<Waker>, cx: &Context<'_>) {
    if !waiting
        .as_ref()
        .is_some_and(|kept| kept.will_wake(cx.waker()))
    {
        *waiting = Some(cx.waker().clone());
    }
}

impl SessionLimit {
    fn hold(&self) -> std::sync::MutexGuard<'_, LimitHold> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The limit while the caller's side holds it; `None` once handed over (or never stated).
    #[must_use]
    pub fn at(&self) -> Option<tokio::time::Instant> {
        self.hold().until
    }

    /// The limit, handed to the connection's supervisor: the caller's side holds it no more.
    #[must_use]
    pub fn hand_over(&self) -> Option<tokio::time::Instant> {
        self.hold().until.take()
    }

    /// The supervisor holding the limit saw it pass: the caller's side is cut at it (woken if it waits).
    pub fn reach(&self) {
        let waiting = {
            let mut hold = self.hold();
            hold.reached = true;
            hold.caller.take()
        };
        if let Some(waiting) = waiting {
            waiting.wake();
        }
    }

    /// Whether the supervisor holding the limit saw it pass.
    #[must_use]
    pub fn reached(&self) -> bool {
        self.hold().reached
    }

    /// Whether the supervisor saw the limit pass; if not, `cx` is woken when it does.
    fn poll_reached(&self, cx: &Context<'_>) -> bool {
        let mut hold = self.hold();
        if !hold.reached {
            keep(&mut hold.caller, cx);
        }
        hold.reached
    }

    /// The session cut at the supervisor's limit has nothing more to write: its plane's last messages,
    /// if it had any, were handed to the caller's side. The response producer drains them into its feed;
    /// the adopted driver closes the connection after draining that feed.
    pub fn over(&self) {
        let waiting = {
            let mut hold = self.hold();
            hold.over = true;
            hold.supervisor.take()
        };
        if let Some(waiting) = waiting {
            waiting.wake();
        }
    }

    /// Ready once the session cut at the supervisor's limit has nothing more to write ([`Self::over`]).
    pub fn poll_over(&self, cx: &mut Context<'_>) -> Poll<()> {
        let mut hold = self.hold();
        if hold.over {
            return Poll::Ready(());
        }
        keep(&mut hold.supervisor, cx);
        Poll::Pending
    }
}

/// What the caller's side knows of how its session is ending.
#[derive(Default)]
struct CallerEnd {
    /// The session reached its limit: the plane session is told the caller is gone, and nothing more is
    /// written for it.
    limited: bool,
    /// The session cut at its limit is writing its plane's last messages (D_ENDING, `P_ENDING`
    /// END_DEADLINE): the caller's side takes them until it is cut again.
    last_words: bool,
    /// Why the session ends, when the end is not the plane's own orderly one.
    cause: Option<Ending>,
}

/// The caller's side of an upgraded session, as the relay reads it: the caller's events, put on the
/// channel whose receiver it holds (by the listener's connection supervisor from the adopted transport
/// session, or by a test), and the session's limit while it holds it ([`SessionLimit`]).
pub struct ClientMessages {
    from_caller: Mutex<mpsc::Receiver<ClientEvent>>,
    /// The session's latest end, held here until the hand-over.
    limit: Arc<SessionLimit>,
    /// The limit's timer, made the first time the plane session waits for the caller.
    alarm: Mutex<Option<Pin<Box<tokio::time::Sleep>>>>,
    end: Mutex<CallerEnd>,
}

impl ClientMessages {
    /// The caller's side over the events `from_caller` receives, ended at `until` at the latest
    /// (`None` = no limit is stated here).
    #[must_use]
    pub fn new(
        from_caller: mpsc::Receiver<ClientEvent>,
        until: Option<tokio::time::Instant>,
    ) -> Self {
        Self {
            from_caller: Mutex::new(from_caller),
            limit: Arc::new(SessionLimit(Mutex::new(LimitHold {
                until,
                ..LimitHold::default()
            }))),
            alarm: Mutex::new(None),
            end: Mutex::new(CallerEnd::default()),
        }
    }

    fn end(&self) -> std::sync::MutexGuard<'_, CallerEnd> {
        self.end.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The session's limit, for the side that takes it over.
    #[must_use]
    pub fn limit(&self) -> &Arc<SessionLimit> {
        &self.limit
    }

    /// Whether the session's limit has passed (while this side holds it), and its plane's last messages
    /// are not being written ([`Self::last_words`]).
    #[must_use]
    pub fn past_limit(&self) -> bool {
        let writing_last = self.end().last_words;
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "no allocation: one clock read per check, taken only when the held session states a limit deadline and is not already reached"
            )
        )]
        let past_limit = !writing_last
            && (self.limit.reached()
                || self
                    .limit
                    .at()
                    .is_some_and(|until| tokio::time::Instant::now() >= until));
        past_limit
    }

    /// Observe the adopted supervisor's cut while waiting to write a message. Its
    /// wake must interrupt output backpressure as well as a wait for caller input.
    /// The plane's deadline ending itself may still write its last messages.
    pub fn poll_supervisor_limit(&self, cx: &Context<'_>) -> bool {
        !self.end().last_words && self.limit.poll_reached(cx)
    }

    /// Whether the session was cut at its limit (and is not writing its plane's last messages).
    #[must_use]
    pub fn limited(&self) -> bool {
        let end = self.end();
        end.limited && !end.last_words
    }

    /// The session is cut at its limit: the caller is gone from here on.
    pub fn cut(&self) {
        let mut end = self.end();
        end.limited = true;
        end.last_words = false;
    }

    /// The session cut at its limit writes its plane's last messages (the answer to `P_ENDING`,
    /// END_DEADLINE): the caller's side takes them until [`Self::cut`] ends it again.
    fn last_words(&self) {
        self.end().last_words = true;
    }

    /// Why the session ends, when the end is not the plane's own orderly one.
    #[must_use]
    pub fn cause(&self) -> Option<Ending> {
        self.end().cause
    }

    /// The next thing the caller did. `Pending` (with `cx`'s waker kept) while it did nothing. After `Closed`
    /// or `Gone` it is not polled again. Cancel-safe: a poll that returned `Pending` took nothing.
    pub fn poll_message(&self, cx: &mut Context<'_>) -> Poll<ClientEvent> {
        // The limit first: a caller that is still talking at the limit is cut all the same. After the
        // hand-over the limit is the connection's supervisor's, not this side's: its clock says when
        // the limit passed, and this side is cut at it then, as at its own.
        if self.limited() || self.limit.poll_reached(cx) {
            self.cut();
            return Poll::Ready(ClientEvent::Gone);
        }
        if let Some(until) = self.limit.at() {
            if self.limited() {
                return Poll::Ready(ClientEvent::Gone);
            }
            let reached = {
                let mut alarm = self.alarm.lock().unwrap_or_else(PoisonError::into_inner);
                let sleep = alarm.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(until)));
                std::future::Future::poll(sleep.as_mut(), cx).is_ready()
            };
            if reached {
                self.cut();
                return Poll::Ready(ClientEvent::Gone);
            }
        }
        let mut from_caller = self
            .from_caller
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        match from_caller.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(event)) => Poll::Ready(event),
            // Every sender was let go: the connection is over.
            Poll::Ready(None) => Poll::Ready(ClientEvent::Gone),
        }
    }

    /// The session is ending for `cause`; told before the END item that follows it is handed over.
    pub fn ending(&self, cause: Ending) {
        self.end().cause = Some(cause);
    }
}

/// One message piece of the far end: `flags` are `MSG_TEXT` or `MSG_BINARY`, with `MSG_FIN` on the last piece.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpMessage {
    pub flags: u32,
    pub bytes: Vec<u8>,
}

/// The transport's message flags as the piece flags the plane is handed (IF §8.6: the same three facts).
#[must_use]
pub const fn piece_flags(message: u32) -> u32 {
    let mut flags = 0;
    if message & MSG_TEXT != 0 {
        flags |= P_TEXT;
    }
    if message & MSG_BINARY != 0 {
        flags |= P_BINARY;
    }
    if message & MSG_FIN != 0 {
        flags |= P_FIN;
    }
    // A piece that states no kind is bytes: a message is never handed to a plane as a non-message piece.
    if flags & (P_TEXT | P_BINARY) == 0 {
        flags |= P_BINARY;
    }
    flags
}

/// What the answers of a forwarded session asked of its message exchange, gathered by
/// [`super::port_upstream`]'s feed from the first answer on: an ordinary session gathers nothing.
#[derive(Debug, Default)]
pub(super) struct Asked {
    /// UP_MSG items for the far end, in answer order.
    pub(super) to_upstream: Vec<(u32, Vec<u8>)>,
    /// UP_END: the far end's side is ended in order after `to_upstream` (only this ends an open body).
    pub(super) up_end: bool,
    /// UP_CUT: the far end's side is cut after `to_upstream` (no end of an open body; it is reset).
    pub(super) up_cut: bool,
    /// FINISH.
    pub(super) finish: bool,
    /// The last WAKE_AT.
    pub(super) wake_at: Option<u64>,
    /// An answer carried RESPOND(101): the upgrade is committed.
    pub(super) switched: bool,
    /// An answer carried END for the caller.
    pub(super) client_end: bool,
    /// The plane wrote body bytes on the message exchange.
    pub(super) breach: bool,
    /// The AUDIT rows the answers stated, in answer order: the relay books them ([`Relay::apply`]).
    pub(super) audits: Vec<AuditRow>,
}

impl Asked {
    /// Takes the message-exchange items out of `answer` (its client items stay: the caller hands them out).
    pub(super) fn take(&mut self, answer: &mut Answer) {
        for item in &answer.client {
            match item {
                ToClient::Head { status, .. } if u32::from(*status) == SWITCHING_PROTOCOLS => {
                    self.switched = true;
                }
                ToClient::End => self.client_end = true,
                _ => {}
            }
        }
        for exchange in answer.exchanges.iter_mut().filter(|e| e.id == 0) {
            // After the commit an exchange item is a message, its end or nothing: a body is not a message.
            if self.switched && !exchange.body.is_empty() {
                self.breach = true;
            }
            self.to_upstream.append(&mut exchange.msgs);
            self.up_end |= exchange.end;
            self.up_cut |= exchange.cut;
        }
        self.audits.append(&mut answer.audits);
        self.finish |= answer.finish;
        if answer.wake_at.is_some() {
            self.wake_at = answer.wake_at;
        }
    }
}

/// How the relay ended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Relayed {
    /// The caller went away (the far end is let go; nothing more is wanted).
    pub(super) gone: bool,
}

enum Event {
    Core(super::port_session::SessionEnding),
    Client(ClientEvent),
    Up(Result<Option<UpMessage>, SendFailed>),
    Timer,
}

struct Relay<'a, R> {
    rest: &'a mut R,
    client: &'a ClientMessages,
    effects: &'a dyn Effects,
    /// The session's books: every AUDIT row a relayed answer states is written there, once.
    books: Option<&'a dyn Books>,
    /// The far end's answer is still read.
    up_open: bool,
    /// The far end still takes messages (an open body whose end went out is still read, never written).
    up_writes: bool,
    /// The caller has not closed and is not gone.
    client_open: bool,
    prefer_far: bool,
    gone: bool,
    /// The far end's failure was told to the plane (once).
    up_failed: bool,
    finished: bool,
    wake_at: Option<u64>,
    /// A message for the far end in pieces: gathered until its last piece, then written whole.
    partial: Option<(u32, Vec<u8>)>,
    /// What the relay itself owes the plane before it waits again.
    owed: VecDeque<Event>,
    /// OUTPUT-GATE: what the plane stated of the messages it hands the caller, on a unit whose selection
    /// holds an output gate ([`screen_out`]).
    window: OutputWindow,
}

impl<R: UpChunks> Relay<'_, R> {
    fn done(&self) -> bool {
        self.finished || self.gone || (!self.up_open && !self.client_open && self.owed.is_empty())
    }

    /// The far end's side is closed by the engine: its close frame goes out, and an open body is ended only
    /// when `orderly` (UP_END; an unfinished message is dropped first). Nothing is written after it, and
    /// nothing is read unless the far end says its answer goes on (an open body's request half was ended).
    async fn close_up(&mut self, orderly: bool) {
        if self.up_writes {
            self.up_writes = false;
            self.partial = None;
            let reads_continue = self.rest.close(orderly).await;
            self.up_open &= reads_continue;
        }
    }

    /// The far end failed or ended: nothing more is read from it or written to it.
    fn up_gone(&mut self) {
        self.up_open = false;
        self.up_writes = false;
        self.partial = None;
    }

    /// One answer's message-exchange items and client items, applied in the plane's order: the caller's
    /// items first (they were written before the far end's in every answer the plane writes), then the far
    /// end's messages, then its end.
    async fn apply<K: Calls + ?Sized>(
        &mut self,
        task: &mut Task<'_, K>,
        mut answer: Answer,
    ) -> Result<(), SessionError> {
        // The relay never applies a write: EMITs held behind one are settled now as not written, so
        // they drop and the session's later EMITs never wait on them.
        task.emits
            .after_writes(answer.emit_ticket(), false, self.effects);
        let mut asked = Asked {
            switched: true,
            ..Asked::default()
        };
        asked.take(&mut answer);
        if asked.breach {
            return Err(SessionError::Violation(Violation::BadRecords));
        }
        // The rows the plane stated go on the session's books (as `port_serve::absorb` books a request
        // answer's), whatever the caller is handed next.
        if let Some(books) = self.books {
            for row in &asked.audits {
                books.audit(row);
            }
        }
        self.effects.observed_usage(task.usage());
        // OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md sections 3, 4): on a unit whose selection holds an output gate a
        // message for the caller goes out only once its gates allowed what the plane stated of it. Refused
        // (or stated not at all): it never reaches the caller and the session ends with the refusal, policy
        // blocked (OUTPUT-GATE-SESSIONS): its plane is told why and only its allowed last message is written.
        self.window.take(&mut answer);
        if let Err(refused) = screen_out(self.effects, &mut self.window, &answer.client).await {
            answer.client.clear();
            let mut last = policy_end(task, &mut self.window, self.effects).await;
            if !self.gone && !last.is_empty() {
                hand_out(self.effects, &mut last).await;
            }
            self.gone = true;
            return Err(refused);
        }
        if !self.gone
            && !answer.client.is_empty()
            && !hand_out(self.effects, &mut answer.client).await
        {
            // The caller's side took nothing more: it is gone. The plane is told once, and the far end is
            // let go.
            if self.client_open {
                self.client_open = false;
                self.owed.push_back(Event::Client(ClientEvent::Gone));
            }
        }
        if asked.client_end {
            self.client_open = false;
        }
        // The crossing report may reach the caller. No message in the same answer may
        // start more work upstream, including messages queued before the 101.
        if self.effects.budget_cut() {
            asked.to_upstream.clear();
        }
        for (flags, bytes) in asked.to_upstream {
            if !self.up_writes {
                // The session is ending: a message for a far end that closed has nowhere to go.
                continue;
            }
            let (kind, mut whole) = self.partial.take().unwrap_or_else(|| (flags, Vec::new()));
            if whole.is_empty() {
                whole = bytes;
            } else {
                whole.extend_from_slice(&bytes);
            }
            if flags & MSG_FIN == 0 {
                self.partial = Some((kind, whole));
                continue;
            }
            let kind = (kind & (MSG_TEXT | MSG_BINARY)) | MSG_FIN;
            if !self.rest.write_message(kind, whole).await {
                // Whether its answer was still open is left for the failure's own event to read.
                self.up_writes = false;
                self.owed.push_back(Event::Up(Err(SendFailed)));
                break;
            }
        }
        // A cut wins over an end in the same answer: only UP_END alone ends cleanly.
        if asked.up_cut {
            self.close_up(false).await;
        } else if asked.up_end {
            self.close_up(true).await;
        }
        if asked.wake_at.is_some() {
            self.wake_at = asked.wake_at;
        }
        self.finished |= asked.finish;
        Ok(())
    }

    /// The next thing either side did, or the plane's wake time.
    async fn wait(&mut self) -> Event {
        if let Some(owed) = self.owed.pop_front() {
            return owed;
        }
        let client = self.client;
        let client_open = self.client_open;
        let up_open = self.up_open;
        let wake_at = self.wake_at;
        let rest = &mut *self.rest;
        let caller = async {
            if client_open {
                Event::Client(std::future::poll_fn(|cx| client.poll_message(cx)).await)
            } else {
                std::future::pending::<Event>().await
            }
        };
        let far = async {
            if up_open {
                Event::Up(rest.next_message().await)
            } else {
                std::future::pending::<Event>().await
            }
        };
        let timer = async {
            match wake_at {
                Some(at) => {
                    // WAKE_AT is absolute on the native plane's Host::mono clock.
                    let now = busbar_plugin_sdk::host_side::host_vt::vt::mono();
                    tokio::time::sleep(Duration::from_nanos(at.saturating_sub(now))).await;
                    Event::Timer
                }
                None => std::future::pending::<Event>().await,
            }
        };
        tokio::select! {
            biased;
            ending = super::port_session::core_ending(self.effects) => Event::Core(ending),
            event = timer => event,
            event = next_stream_event(&mut self.prefer_far,caller,far) => event,
        }
    }
}

async fn next_stream_event(
    prefer_far: &mut bool,
    caller: impl std::future::Future<Output = Event>,
    far: impl std::future::Future<Output = Event>,
) -> Event {
    let event = if *prefer_far {
        tokio::select! {biased; event=far=>event, event=caller=>event}
    } else {
        tokio::select! {biased; event=caller=>event, event=far=>event}
    };
    *prefer_far = matches!(&event, Event::Client(_));
    event
}

/// One REFUSAL(502) for the plane: the far end failed mid-session.
fn upstream_failed() -> Result<Reply, SessionError> {
    let mut refusal = Reply::new();
    encode_refusal(&mut refusal, 502, R_NO_ROUTE, UPSTREAM_FAILED)
        .map_err(|_| SessionError::Encode)?;
    Ok(refusal)
}

/// A message session whose unit reached its spend ceiling ends here, refused `R_BUDGET`: first its plane
/// (D_ENDING) is told why (`P_ENDING`, END_BUDGET_EXHAUSTED) and its last messages are written to the
/// caller. A unit within budget goes on.
///
/// # Errors
/// `CoreRefused(R_BUDGET)` once the unit was cut, or the plane's last answer broke the relay's rules.
async fn budget_end<K: Calls + ?Sized, R: UpChunks>(
    task: &mut Task<'_, K>,
    relay: &mut Relay<'_, R>,
    effects: &dyn Effects,
) -> Result<(), SessionError> {
    if !effects.budget_cut() {
        return Ok(());
    }
    if let Some(last) = task.ending(busbar_plugin_sdk::plane::END_BUDGET_EXHAUSTED, effects) {
        relay.apply(task, last).await?;
    }
    super::port_session::within_budget(effects)
}

/// A message session cut at its limit ends here: its plane (D_ENDING) is told why (`P_ENDING`,
/// END_DEADLINE) and its last messages are written to the caller; then the cut stands and the caller is
/// gone, as at any limit.
///
/// # Errors
/// The plane's last answer broke the relay's rules.
async fn deadline_end<K: Calls + ?Sized, R: UpChunks>(
    task: &mut Task<'_, K>,
    relay: &mut Relay<'_, R>,
    effects: &dyn Effects,
) -> Result<(), SessionError> {
    let client = relay.client;
    client.last_words();
    let applied = match task.ending(busbar_plugin_sdk::plane::END_DEADLINE, effects) {
        Some(last) => relay.apply(task, last).await,
        None => Ok(()),
    };
    client.cut();
    relay.gone = true;
    applied
}

/// Relays one committed upgrade session to its end (see the module docs). `asked` is what the answers up to
/// and including the commit asked of the message exchange; their client items (the 101 among them) were
/// already handed out by the caller. `queued` are the messages the `upstream` answer wrote for the far end
/// before it answered: they go first.
///
/// # Errors
/// A plane call refused, failed or faulted, or the plane wrote a body on its message exchange. The far end
/// is closed before the error is returned.
pub(super) async fn relay<K: Calls + ?Sized, R: UpChunks>(
    task: &mut Task<'_, K>,
    rest: &mut R,
    client: &ClientMessages,
    asked: Asked,
    effects: &dyn Effects,
    books: Option<&dyn Books>,
) -> Result<Relayed, SessionError> {
    let queued = rest.take_queued();
    let mut relay = Relay {
        rest,
        client,
        effects,
        books,
        up_open: true,
        up_writes: true,
        client_open: true,
        prefer_far: false,
        gone: false,
        up_failed: false,
        finished: false,
        wake_at: None,
        partial: None,
        owed: VecDeque::new(),
        window: OutputWindow::default(),
    };
    let outcome = async {
        // The commit's own asks, as an answer with no client items left to hand out.
        let mut first = Answer::default();
        if let Some(open) = first_exchange(&mut first) {
            open.msgs = queued;
            open.msgs.extend(asked.to_upstream);
            open.end = asked.up_end;
            open.cut = asked.up_cut;
        }
        first.finish = asked.finish;
        first.wake_at = asked.wake_at;
        first.audits = asked.audits;
        if asked.breach {
            return Err(SessionError::Violation(Violation::BadRecords));
        }
        // The upgrade is committed: its unit is a live session's from here, cut at the checkpoint
        // that dries a hard budget limit (SESSION-BUDGET-CUT), where a request unit would finish.
        effects.session_live();
        if asked.client_end {
            // The plane ended the caller's side in the very answer that committed it.
            relay.client_open = false;
        }
        relay.apply(task, first).await?;
        // The unit reached its spend ceiling: a message session that has not ended ends here (BUDGET-CUT),
        // after the last message its plane writes for the reason (D_ENDING).
        if !relay.done() {
            budget_end(task, &mut relay, effects).await?;
        }
        while !relay.done() {
            let answer = match relay.wait().await {
                Event::Core(ending) => {
                    relay.close_up(false).await;
                    if let Some(last) =
                        task.ending_with_drain(ending.reason, ending.remaining, effects)
                    {
                        relay.apply(task, last).await?;
                    }
                    relay.gone = true;
                    break;
                }

                Event::Client(ClientEvent::Message { flags, bytes }) => {
                    task.piece(FROM_CLIENT, 0, piece_flags(flags), &bytes, effects)?
                }
                Event::Client(ClientEvent::Closed) => {
                    relay.client_open = false;
                    task.piece(FROM_CLIENT, 0, P_END, &[], effects)?
                }
                Event::Client(ClientEvent::Gone) => {
                    relay.client_open = false;
                    if client.limited() && task.told_why_it_ends() {
                        // The engine cut the caller at the session's limit (a finishing session is still
                        // bounded by it): a D_ENDING plane is told why and its last messages are written
                        // before the cut stands. Nothing else is called on the session but its end.
                        deadline_end(task, &mut relay, effects).await?;
                        continue;
                    }
                    relay.gone = true;
                    task.piece(FROM_CORE, 0, P_CLIENT_GONE, &[], effects)?
                }
                Event::Client(ClientEvent::Draining(notice)) => {
                    // The engine drains: the plane (D_ENDING) is told why and its last messages are
                    // handed out, then the connection closes the caller's side as a restart. Nothing
                    // more of the caller is read.
                    client.ending(Ending::Draining);
                    relay.client_open = false;
                    if let Some(last) = task.ending(busbar_plugin_sdk::plane::END_DRAINING, effects)
                    {
                        relay.apply(task, last).await?;
                    }
                    notice.answer();
                    // The session ends here, as an engine ending does: the far end is let go, so the
                    // unit settles inside the drain window whether or not the plane states D_ENDING
                    // (a far end left open would hold the unit, and the drain, to its cut).
                    relay.close_up(false).await;
                    relay.gone = true;
                    break;
                }
                Event::Up(Ok(Some(message))) => task.piece(
                    FROM_UPSTREAM,
                    0,
                    piece_flags(message.flags),
                    &message.bytes,
                    effects,
                )?,
                Event::Up(Ok(None)) => {
                    if relay.rest.open_request_body() {
                        relay.up_open = false;
                    } else {
                        relay.up_gone();
                    }
                    task.piece(FROM_UPSTREAM, 0, P_END, &[], effects)?
                }
                Event::Up(Err(SendFailed)) => {
                    let answering = relay.up_open;
                    relay.up_gone();
                    if relay.up_failed {
                        continue;
                    }
                    relay.up_failed = true;
                    // The caller's close says so: this is not the plane's orderly end. Where the far end
                    // closed with a code an endpoint may send, the caller's close carries that code; any
                    // other code, and a failure with none, is the failure's close.
                    let ending = relay
                        .rest
                        .close_code()
                        .and_then(caller_close_code)
                        .map_or(Ending::UpstreamFailed, Ending::UpstreamClosed);
                    client.ending(ending);
                    // C-45: told before the plane is, so the hold is judged on what was recorded before the failure.
                    // A failure of core's own is none of the far end's, nor is one met once either side had ended.
                    let failed = relay.client_open
                        && answering
                        && far_end_fault(relay.rest.close_code())
                        && !relay.rest.own_fault();
                    if let Some(books) = relay.books.filter(|_| failed) {
                        books.far_end_failed();
                    }
                    let refusal = upstream_failed()?;
                    task.piece(FROM_UPSTREAM, 0, P_ERROR, refusal.as_bytes(), effects)?
                }
                Event::Timer => {
                    relay.wake_at = None;
                    task.piece(FROM_CORE, 0, P_TIMER, &[], effects)?
                }
            };
            relay.apply(task, answer).await?;
            if !relay.done() {
                budget_end(task, &mut relay, effects).await?;
            }
        }
        Ok(())
    }
    .await;
    // Every exit lets the far end go: its close frame when it is still open, nothing when it already ended.
    // No exit here is the plane's UP_END (that was applied above): an open body is shut unended and reset.
    relay.close_up(false).await;
    effects.observed_usage(task.usage());
    outcome.map(|()| Relayed { gone: relay.gone })
}

/// The exchange 0 of an answer the relay builds for the commit's own asks.
fn first_exchange(answer: &mut Answer) -> Option<&mut super::port_session::UpExchange> {
    answer
        .exchanges
        .push(super::port_session::UpExchange::default());
    answer.exchanges.last_mut()
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_duplex_tests.rs"]
mod tests;
