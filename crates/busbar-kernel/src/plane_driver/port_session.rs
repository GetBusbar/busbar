// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The session task core over the plane port (IF §8.6, §11.3, PLANE-DRIVER.md slice 2). One [`Task`] drives one
//! plane session through `request`, `piece`, `rewrite` and `end`; every answer is decoded once into an [`Answer`]
//! whose client side is an ordered list of [`ToClient`] items, applied to the client through the existing
//! [`ClientSink`] ([`hand_out`]).
//!
//! The once rules live in [`Once`], the one place that knows whether this session already forwarded or began its
//! client response: FORWARD (with its wants and EXPECTs) is accepted in the `request` answer or in a
//! `piece(FROM_CORE)` answer, once, and never after the response began or beside a to-client item (answer first,
//! the one exception: while the session holds an accepted rendezvous exchange that is still open, a
//! `piece(FROM_CORE)` answer after the client response was ended; `Once::forward`). A second or
//! late FORWARD is handled exactly as an adapter FAULT: the session ends (the handle is dropped, which cancels it)
//! and the caller learns [`Violation`]; [`super::port_charge::charge`] hands it to the port's `charge` entry, which
//! charges the image as the loader does for a break its own decode finds (the instance quarantined, `plugin_fault`
//! audited).
//!
//! The calls are synchronous: each is one direct entry through the busbar-ffi door on the thread that drives the
//! session, which is the request's own task. What a session waits for between calls (the far end, the store, the
//! client) is awaited, never blocked on. The [`Calls`] trait is the seam the tests fake: `PlaneSession` is an ffi
//! handle, so a core test cannot build one.

use std::sync::Arc;
use std::task::{Context, Poll};

/// Test support: runs a session future to its end on a current-thread runtime of its own, as a plain `#[test]`
/// drives one (the runtime is built through `crate::rt`, the one place a core runtime is built).
#[cfg(test)]
pub(crate) fn finish<F: std::future::Future>(future: F) -> F::Output {
    crate::rt::current_thread()
        .enable_all()
        .build()
        .expect("a test runtime")
        .block_on(future)
}

/// State that one session's task alone reads and writes, kept behind this one type so the choice of how it is
/// shared is made here and nowhere else. Today the session future is `Send` (the listener spawns it with
/// `tokio::spawn`), so this is an uncontended `Mutex`: one compare-exchange, no system call. A `!Send` future on a
/// per-core local task set would make it a plain cell, with no change to any user. The guard never leaves
/// [`Owned::with`], so it is never held across an await and never nested.
#[derive(Debug, Default)]
pub(crate) struct Owned<T>(std::sync::Mutex<T>);

impl<T> Owned<T> {
    pub(crate) const fn new(value: T) -> Self {
        Self(std::sync::Mutex::new(value))
    }

    /// Runs `f` on the value.
    pub(crate) fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        f(&mut self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner))
    }

    pub(crate) fn get(&self) -> T
    where
        T: Copy,
    {
        self.with(|value| *value)
    }

    /// Stores `value`; the value it replaces is dropped after the guard is released.
    pub(crate) fn set(&self, value: T) {
        drop(self.replace(value));
    }

    pub(crate) fn take(&self) -> T
    where
        T: Default,
    {
        self.with(std::mem::take)
    }

    pub(crate) fn replace(&self, value: T) -> T {
        self.with(|held| std::mem::replace(held, value))
    }
}

use busbar_plugin_sdk::plane::{
    UsageRec, ATT_DECLINE, ATT_OK, ATT_RELAY, ATT_RETRY, AUDIT_APPLIED, AUDIT_DEGRADED,
    AUDIT_REJECTED, FROM_CORE, FROM_UPSTREAM, F_TRANSLATION_FROM, F_TRANSLATION_TO,
    JUDGE_REFUSE_PRIVATE, JUDGE_RESOLVE, WORK_OPEN, W_NEEDS,
};
use busbar_ports::plane::{PlaneIn, PlaneOut, PlanePort, PlaneSession, TargetIn};
use busbar_ports::{FactRef, FactVal, PortError};

use super::port_channels::Channels;
use super::port_intents::{Detach, Intent, Lent};
use super::port_money::AuditRow;
use super::usage::{SessionUsage, UsageInvalid};
use super::HeadFields;

#[path = "port_prepared.rs"]
mod prepared;
pub use prepared::RequestDeclaration;
use prepared::{FrozenUsage, PreparationFacts};

/// A plane's usage facts, its declared usage classes and its attempt classes (the plane's own shared lists).
pub type UsageMetadata = (u64, Arc<[busbar_ports::plane::UsageClass]>, Arc<[Box<str>]>);

/// What a session's route says of media sessions (a declared route capability, D_ROUTE_MEDIA), read once when
/// the session begins from the mounted generation's port, so a running session can never widen it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MediaRule {
    /// The route declares D_ROUTE_MEDIA: its accepts, remote leg and mirror rule, on every unit.
    Declared(busbar_ports::plane::RouteMedia),
    /// The route declares none: the session states no RENDEZVOUS and opens no datagram leg, on any unit.
    #[default]
    Closed,
}

/// One plane instance's count of the FORWARDs it had refused for naming another walk than the unit was admitted on
/// (`forward_walk_refused`, MC3), and its report window: one line per instance per `push::held::REPORT_MS`, carrying
/// the repeats it held. The same count-and-window shape as the anonymous push refusals (`push::held`), atomics only.
#[derive(Debug, Default)]
pub struct WalkRefusals {
    /// Refused, monotonic.
    count: std::sync::atomic::AtomicU64,
    /// Refused since the last reported one.
    unreported: std::sync::atomic::AtomicU64,
    /// When the last one was reported (UNIX ms; 0 = never).
    reported_at: std::sync::atomic::AtomicU64,
}

impl WalkRefusals {
    #[must_use]
    pub const fn new() -> Self {
        Self {
            count: std::sync::atomic::AtomicU64::new(0),
            unreported: std::sync::atomic::AtomicU64::new(0),
            reported_at: std::sync::atomic::AtomicU64::new(0),
        }
    }

    /// The FORWARDs this instance had refused so far.
    #[must_use]
    pub fn count(&self) -> u64 {
        self.count.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// One refusal at `now` (UNIX ms): counted; `Some(repeats)` when its line is due (the first of a window, with the
    /// refusals held since the last line), `None` when it is held for the next one.
    pub fn refused(&self, now: u64) -> Option<u64> {
        use std::sync::atomic::Ordering::Relaxed;
        self.count.fetch_add(1, Relaxed);
        self.unreported.fetch_add(1, Relaxed);
        let last = self.reported_at.load(Relaxed);
        if last != 0 && now.saturating_sub(last) < crate::push::held::REPORT_MS {
            return None;
        }
        self.reported_at
            .compare_exchange(last, now.max(1), Relaxed, Relaxed)
            .ok()?;
        Some(self.unreported.swap(0, Relaxed))
    }
}

/// The most bytes of a plane-written member text a log line carries.
const LOGGED_NAME_MAX: usize = 64;

/// `text` cut to [`LOGGED_NAME_MAX`] bytes (on a character boundary), for a log line: the plane wrote it.
fn bounded(text: &str) -> &str {
    let mut end = text.len().min(LOGGED_NAME_MAX);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    &text[..end]
}

/// The plane's calls on one session, as a driver sees them. The port implements it; a test implements it over a
/// script.
pub trait Calls {
    type Session: Send + 'static;

    /// The plane's usage facts and its declared classes and attempt classes, as the plane's own
    /// shared lists: a session freezes its declaration by sharing them, never by copying.
    fn usage_metadata(&self) -> UsageMetadata {
        (0, Arc::default(), Arc::default())
    }

    /// Declared resource kinds require the separate completed resource admission producer.
    fn resource_scoped(&self, _route: u32) -> bool {
        false
    }

    /// The fact keys the plane declares (D_FACT_KEY): (key, FK_* flags, name), in describe order.
    fn fact_keys(&self) -> &[(u32, u32, Box<str>)] {
        &[]
    }

    /// The protocol words the plane declares (D_PROVIDER_PROTOCOL), in describe order: the only words a
    /// translation fact may name (F_TRANSLATION_FROM, F_TRANSLATION_TO).
    fn protocols(&self) -> &[Box<str>] {
        &[]
    }

    /// The top-level keys a hook's REWRITE may carry for the plane (D_REWRITE_KEY), in describe order. Empty:
    /// the plane is handed no REWRITE (`port_hooks::stage` refuses every one before `rewrite`).
    fn rewrite_keys(&self) -> &[Box<str>] {
        &[]
    }

    /// What `route` says of media sessions ([`MediaRule`]). The default: it declares none (closed).
    fn route_media(&self, _route: u32) -> MediaRule {
        MediaRule::Closed
    }

    /// D_ENDING: the plane answers core's end-with-reason (`P_ENDING`) on its live sessions.
    fn ending(&self) -> bool {
        false
    }

    /// D_SESSION_CEILING_S: the longest the plane's sessions may last, in whole seconds; `0` = it states none
    /// (`super::port::session_ceiling_secs`). A held media session ends at it.
    fn session_ceiling_secs(&self) -> u64 {
        0
    }

    fn request(
        &self,
        req: &PlaneIn<'_>,
        body: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<Self::Session, PortError>;

    fn piece(
        &self,
        s: &mut Self::Session,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError>;

    fn rewrite(
        &self,
        s: &mut Self::Session,
        conversation: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError>;

    fn end(&self, s: Self::Session, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError>;

    fn probe(
        &self,
        t: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<Self::Session, PortError>;

    fn render(
        &self,
        req: &PlaneIn<'_>,
        what: u32,
        arg: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError>;

    fn upstream(
        &self,
        s: &mut Self::Session,
        t: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError>;

    fn channel(
        &self,
        _session: &mut Self::Session,
        _target: &TargetIn<'_>,
        _sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(PortError::Refused {
            code: busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
            text: "".into(),
            error: None,
        })
    }
}

/// For a plane port of any lifetime, so a session future borrowing one stays `Send` for every borrow (a spawned
/// request's future is checked for all of them).
impl<'p> Calls for dyn PlanePort + 'p {
    type Session = PlaneSession;

    fn channel(
        &self,
        session: &mut PlaneSession,
        target: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        PlanePort::channel(self, session, target, sink)
    }

    fn usage_metadata(&self) -> UsageMetadata {
        let (classes, attempt_classes) = self.usage_shared();
        (self.facts(), classes, attempt_classes)
    }

    fn resource_scoped(&self, route: u32) -> bool {
        !self.resource_kinds(route).is_empty()
    }

    fn fact_keys(&self) -> &[(u32, u32, Box<str>)] {
        PlanePort::fact_keys(self)
    }

    fn protocols(&self) -> &[Box<str>] {
        PlanePort::protocols(self)
    }

    fn rewrite_keys(&self) -> &[Box<str>] {
        PlanePort::rewrite_keys(self)
    }

    fn route_media(&self, route: u32) -> MediaRule {
        PlanePort::route_media(self, route).map_or(MediaRule::Closed, MediaRule::Declared)
    }

    fn ending(&self) -> bool {
        PlanePort::ending(self)
    }

    fn session_ceiling_secs(&self) -> u64 {
        PlanePort::session_ceiling_s(self).unwrap_or(0)
    }

    fn request(
        &self,
        req: &PlaneIn<'_>,
        body: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<PlaneSession, PortError> {
        PlanePort::request(self, req, body, sink)
    }

    fn piece(
        &self,
        s: &mut PlaneSession,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        PlanePort::piece(self, s, from, exchange, flags, bytes, sink)
    }

    fn rewrite(
        &self,
        s: &mut PlaneSession,
        conversation: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        PlanePort::rewrite(self, s, conversation, sink)
    }

    fn end(&self, s: PlaneSession, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError> {
        PlanePort::end(self, s, sink)
    }

    fn probe(
        &self,
        t: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<PlaneSession, PortError> {
        PlanePort::probe(self, t, sink)
    }

    fn render(
        &self,
        req: &PlaneIn<'_>,
        what: u32,
        arg: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        PlanePort::render(self, req, what, arg, sink)
    }

    fn upstream(
        &self,
        s: &mut PlaneSession,
        t: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        PlanePort::upstream(self, s, t, sink)
    }
}

/// The highest egress class a JUDGE may name (the five `egress::*` numbers, 0..=4).
const EGRESS_CLASS_MAX: u32 = 4;

/// Which call produced an answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    Request,
    Channel,
    Piece(u32),
    Upstream,
    Rewrite,
    Render,
    Probe,
    End,
}

/// What core does not accept from a session, handled as an adapter FAULT (§8.6).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Violation {
    /// A second FORWARD.
    SecondForward,
    /// FORWARD after the client response began (outside answer first, `Once::forward`), or beside a to-client
    /// item.
    LateForward,
    /// FORWARD (or a WANT/EXPECT) in an answer that is not a `request` or `piece(FROM_CORE)` answer.
    ForwardOutOfPlace(Origin),
    /// A deferred FORWARD (in a `piece(FROM_CORE)` answer) beside an intent: it may carry its wants, EXPECT*,
    /// the accounting items and the writes (STORE, DELETE, COMMIT), never an intent core resolves (IF plane.rs
    /// `piece`, round 18).
    ForwardBesideIntent,
    /// UP_NEW on a session with no current target: none is set before a FORWARD (IF plane.rs `UpNew`, round 18).
    NoTarget,
    /// A to-client item after the response's END.
    AfterEnd,
    /// A USAGE the session may not keep (class, scale or source).
    Usage(UsageInvalid),
    /// An ATTEMPT in an answer that is not an `upstream` or `piece(FROM_UPSTREAM)` answer, or an ATT_DECLINE
    /// anywhere but `upstream`.
    AttemptOutOfPlace(Origin),
    /// An ATTEMPT RETRY, HARD or DECLINE beside a to-client record.
    AttemptWithResponse,
    /// An ATTEMPT verdict that is not ATT_OK..=ATT_DECLINE.
    BadAttempt,
    /// An AUDIT with no known verdict or no action.
    BadAudit,
    /// An upstream exchange item (UP_*, EX_MSG) in an answer that is not an `upstream`, `piece` or `probe` answer.
    UpstreamOutOfPlace(Origin),
    /// UP_NEW with exchange 0 (exchange 0 is the session's first, stated by `upstream`).
    BadExchange,
    /// An `upstream` or `probe` answer that is neither ATT_DECLINE nor an exchange 0.
    MissingExchange,
    /// A plane whose answers to core-resolved results keep stating more intents, past the round bound.
    IntentStorm,
    /// A JUDGE outside a `request` or `piece` answer, an egress class past 4 or the operator-infrastructure class (2, BUSBAR-6014), or a flag bit that is not
    /// JUDGE_RESOLVE or JUDGE_REFUSE_PRIVATE (§8.6 round 16: BadRecords).
    BadJudge,
    /// The walk an answer states beside its RV_ACCEPT (MEDIA-ANSWER-FIRST, INTERFACE-MOVE row 25) is not the session's
    /// one statement of it, made before its admission, beside one accept, in words core reads.
    AcceptWalk,
    /// A record the adapter validated did not read back (a core bug or a changed wire: the session is cut).
    BadRecords,
}

/// Why a session call produced no usable answer.
#[derive(Debug)]
pub enum SessionError {
    /// A core-owned running-unit refusal, rendered through the actual route's mapping.
    CoreRefused(u32),
    /// The original request's one monetary admission refused before effects.
    AdmissionRefused(crate::refusal::ClientRefusal),
    /// Enforcement cannot discover its scope without first performing an effect.
    HookPrerequisite,
    /// A completed native hook stage refused this unit before any provider effect.
    HookRefused(crate::refusal::ClientRefusal),
    /// The plane refused, failed or faulted; the port already handled the image.
    Port(PortError),
    /// The plane broke a once rule; the session is cancelled.
    Violation(Violation),
    /// The session is over (`end` ran, or an earlier call failed and dropped it).
    Over,
    /// The answer carries an item a later slice drives.
    NotDriven,
    /// A DATA unit's answer appends to the caller's own chain (`LK_CALLER | LK_CHAIN`) for a caller
    /// with no verified subject (the anonymous caller): refused, the session is cancelled.
    UnverifiedCallerChain,
    /// Core could not encode the call's argument.
    Encode,
    /// The client side's core-decided end ([`ClientSink::cut`]) fired while the walk waited for a
    /// far end's reply to open: the far end is let go before it answered, and the unit settles at
    /// the cut (its owner bills it; nothing was fed to the plane from that far end).
    Cut,
}

/// One item the client sees, in the order the plane wrote it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToClient {
    Head {
        status: u16,
        fields: HeadFields,
    },
    Body(Vec<u8>),
    Msg {
        flags: u32,
        bytes: Vec<u8>,
    },
    /// The client trailer fields: one `emit(E_TRAILERS)`; trailers-only on HTTP/2 when no `Body` preceded it.
    Trailers(HeadFields),
    End,
}

/// A FORWARD: core now picks candidates and calls `upstream`.
#[derive(Debug, Clone, PartialEq)]
pub struct Forward {
    pub stream: bool,
    /// The wants stated after the FORWARD, in order: private (MCa), so they grow only through [`Self::want`],
    /// which drops a walk read before them; read them through [`Self::wants`].
    wants: Vec<(u32, FactVal)>,
    /// What `wants` say, read once on first ask ([`Self::walk`]): a FORWARD's wants are read once, whoever asks.
    walk: std::sync::OnceLock<super::port_upstream::Wants>,
}

impl Forward {
    /// A FORWARD that states no want yet.
    #[must_use]
    pub fn new(stream: bool) -> Self {
        Self {
            stream,
            wants: Vec::new(),
            walk: std::sync::OnceLock::new(),
        }
    }

    /// The wants stated after the FORWARD, in order.
    #[must_use]
    pub fn wants(&self) -> &[(u32, FactVal)] {
        &self.wants
    }

    /// One more want stated after the FORWARD. A walk read before it no longer says every want, so it is
    /// dropped and the next [`Self::walk`] reads them all (MCa): the walk is always the whole answer's.
    fn want(&mut self, key: u32, value: FactVal) {
        self.wants.push((key, value));
        self.walk = std::sync::OnceLock::new();
    }

    /// The walk this FORWARD's wants state ([`super::port_upstream::Wants::from_facts`], once). Asked only of a
    /// whole answer: its wants are all stated by then.
    #[must_use]
    pub fn walk(&self) -> &super::port_upstream::Wants {
        self.walk
            .get_or_init(|| super::port_upstream::Wants::from_facts(&self.wants))
    }
}

/// One USAGE the plane stated (IF §12.4): its running total for (class, source).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsageItem {
    pub class: Box<str>,
    pub amount: u64,
    pub scale: u32,
    pub source: u32,
}

/// One EXPECT: this request's expected usage of a class, for candidate cost recipes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectItem {
    pub class: Box<str>,
    pub amount: u64,
    pub scale: u32,
}

/// One ATTEMPT (IF §8.6): `reason` is operator-only text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttemptItem {
    pub verdict: u32,
    pub class: u32,
    pub retry_after_s: u64,
    pub reason: Box<str>,
}

/// Owned copy of the actual encoder's resource descriptor echo.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResourceEcho {
    pub invocation: u64,
    pub generation: u64,
    pub route: u32,
    pub descriptor: u32,
    pub instance: Box<str>,
}

impl ResourceEcho {
    pub fn borrowed(&self) -> busbar_plugin_sdk::resource_admission::DescriptorEcho<'_> {
        busbar_plugin_sdk::resource_admission::DescriptorEcho {
            invocation: self.invocation,
            generation: self.generation,
            route: self.route,
            descriptor: self.descriptor,
            instance: &self.instance,
        }
    }
}

/// One upstream exchange requested by the plane. Echo custody stays with its exact operands.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct UpExchange {
    /// The actual upstream encoder's response; never regenerated from expected input.
    pub resource_echo: Option<ResourceEcho>,
    pub id: u32,
    pub carrier: u32,
    pub outbound: u32,
    pub method: Option<Box<str>>,
    pub path: Option<Box<str>>,
    pub scope: Option<Box<str>>,
    pub headers: HeadFields,
    pub body: Vec<u8>,
    /// UP_MSG items: (flags, bytes).
    pub msgs: Vec<(u32, Vec<u8>)>,
    pub end: bool,
    pub cut: bool,
    /// UP_OPEN: the request body is opened and ended only by UP_END (exchange 0 of a message session, on a
    /// carrier without messages; `PortSession::checked` refuses it anywhere else).
    pub open: bool,
    /// UP_ORIGIN_PATH (plane revision 2, the UP_ORIGIN_PATH ruling): `path` is origin-relative, resolved against
    /// the member's own origin, never under its url (`far_end::origin_join_into`).
    pub origin_path: bool,
}

/// One EX_MSG: a message on exchange `exchange`, on `stream`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExMsgItem {
    pub exchange: u32,
    pub flags: u32,
    pub stream: u64,
    pub bytes: Vec<u8>,
}

/// One answer, decoded. Applied in the order the plane wrote it.
#[derive(Debug, Default)]
pub struct Answer {
    pub(super) command_channel: bool,
    emitted: bool,
    /// Where the EMITs of an answer that states a write wait in its session until it applied that write
    /// ([`Buffered::release_for`], [`EmitQueue::after_writes`]).
    emits: Option<EmitTicket>,
    /// The answer stated an attempt's usage (ATTEMPT_USAGE): no admitted attempt takes it.
    attempt_usage: bool,
    attempt_end: Option<busbar_ports::codec::fallback_wire::AttemptEnd>,
    preparation: PreparationFacts,
    resource_echo: Option<ResourceEcho>,
    pub client: Vec<ToClient>,
    pub forward: Option<Forward>,
    pub facts: Vec<(u32, FactVal)>,
    /// The plane's generic hook projection, kept in wiping custody until its hook stage ends.
    pub conversation: Option<busbar_contract::secure::SecureVec>,
    /// The plane's hook projection fields by the names it declared (PROJECT_FIELD), in answer order.
    pub fields: Vec<(Box<str>, Box<str>)>,
    /// The plane's content document (CONTENT) with its declared type, kept in wiping custody like the
    /// conversation.
    pub content: Option<(Arc<str>, busbar_contract::secure::SecureVec)>,
    /// OUTPUT-GATE: the plane's output document (OUTPUT) of the answered attempt with its declared type
    /// (D_OUTPUT_CONTENT_TYPE), stated with the to-client END under RQ_OUTPUT; kept in wiping custody until the
    /// unit's output gates have read it.
    pub output: Option<(Arc<str>, busbar_contract::secure::SecureVec)>,
    /// OUTPUT-GATE: the plane said this answer hands the client content its OUTPUT does not state
    /// (OUTPUT_UNREAD: an image, audio, a block it does not represent). Core refuses the window it is in.
    pub unread: bool,
    pub finish: bool,
    /// An item a later slice drives (intents, accounting, upstream exchanges, records).
    pub later: bool,
    /// USAGE records in answer order (cumulative; the task keeps the last per class and source).
    pub usage: Vec<UsageItem>,
    /// INTERFACE-MOVE row 11: USAGE_UNREAD, the plane's statement that this answer's usage could not be read
    /// (its UR_* wire reason: UR_UNREADABLE or UR_TRUNCATED). `Task::checked` keeps it on the session's usage
    /// ([`SessionUsage::state_unread`]); the session's end marks the unit unread from it, once (BUSBAR-5046).
    pub usage_unread: Option<u8>,
    pub expects: Vec<ExpectItem>,
    /// The outcome of the current attempt, or ATT_DECLINE from `upstream`.
    pub attempt: Option<AttemptItem>,
    /// AUDIT rows in answer order.
    pub audits: Vec<AuditRow>,
    /// The exchanges this answer asks core to send, in the order they began.
    pub exchanges: Vec<UpExchange>,
    pub ex_msgs: Vec<ExMsgItem>,
    /// The intents of the answer, in answer order: core resolves them (`Task::resolve`) before any other call.
    pub intents: Vec<Intent>,
    /// The bytes the intents name, copied once from the plane's output.
    pub lent: Lent,
    /// WAKE_AT: the monotonic time (ns) core answers with `P_TIMER` when it passes.
    pub wake_at: Option<u64>,
    /// DETACH: the session outlives its client response.
    pub detach: Option<Detach>,
    pub violation: Option<Violation>,
    /// The exchange the answer is writing now (UP_CARRIER, UP_NEW, UP_METHOD start one), until a client item.
    up_open: Option<usize>,
    /// The exchange a body-only answer belongs to: the one the `piece` named.
    default_exchange: u32,
    head: Option<(u16, HeadFields)>,
    trailers: Option<HeadFields>,
}

/// Effects the plane's answer has outside the client, applied at once, in sink order. `Sync`: a session's effects
/// are borrowed across the awaits of its task.
pub trait Effects: Sync {
    /// Funds a render argument larger than a plugin Reply.
    fn render_request(&self) -> Option<&crate::limits::process_admission::RequestLease> {
        None
    }
    fn admission_owner(&self) -> Option<&Arc<super::port_admission::Pending>> {
        None
    }
    fn data(&self) -> Option<&Arc<crate::auth::native_data::NativeDataPending>> {
        None
    }
    fn admission(&self) -> Option<&super::port_admission::Pending> {
        None
    }
    fn hooks(&self) -> Option<&super::port_hooks::Invocation> {
        None
    }
    /// The one member this request's walk may name: the value of the resource a credential core issued
    /// (I_ISSUE_FOR_RESOURCE) was sealed for, where that credential admitted the request on a HOLDER route and its
    /// kind is the route's walk kind (`auth::native_ticket::issued_walk_member`). A FORWARD whose walk names any
    /// other member, or none, is refused before any upstream byte (`port_serve::issued_walk`). `None`: the request's
    /// admission binds no member. Every wrapper forwards it.
    fn issued_member(&self) -> Option<&str> {
        None
    }
    fn routing(
        &self,
        _attempt: u32,
        _member: &str,
        _remaining: Option<usize>,
        _failed: Option<&str>,
    ) {
    }
    fn response(&self, _status: u16) {}
    fn observed_usage(&self, _usage: &super::usage::SessionUsage) {}
    /// The money answered `Cut` to a running checkpoint of this session's unit (its spend ceiling was
    /// reached): the session ends at once ([`within_budget`]). Default: never.
    fn budget_cut(&self) -> bool {
        false
    }
    /// The session committed a live message session (an upgrade the relay carries): its unit is a
    /// live session's from here, so a running checkpoint that dries a hard budget limit answers `Cut`
    /// ([`Self::budget_cut`]), where a request unit finishes. Default: nothing.
    fn session_live(&self) {}
    /// A member's far end is about to be dialled for this session (the unit has run from here on).
    fn dialled(&self) {}

    /// Execution context supplied by the root's admitted dispatch. Open/check and
    /// health-only operations have no nested execution authority.
    fn invocation(&self) -> Option<&crate::host_services::InvocationContext> {
        None
    }

    /// `PlaneOut::Emit`: bytes for a line carrier (§12.23).
    fn emit(&self, carrier: u64, bytes: &[u8]);

    /// Where the client's items go as the plane writes them (a streamed reply). `None` = they are collected and
    /// returned when the session ends.
    fn client(&self) -> Option<&dyn ClientSink> {
        None
    }

    /// OUTPUT-GATE: whether this unit's frozen selection holds an output gate (`phase: [output]`): its
    /// answered attempt's client items are then held until their END and handed out only once
    /// [`Effects::screen_output`] allowed them. Default: none (nothing is held, today's path).
    fn screens_output(&self) -> bool {
        false
    }

    /// The selected route explicitly permits content declared OUTPUT_UNREAD. Default: deny.
    fn allow_unread_output(&self) -> bool {
        false
    }

    /// OUTPUT-GATE: the client bytes a screened unit holds back of a streamed answer before its output gates
    /// screen them (the smallest `output_window_bytes` of its output gates). Read only when
    /// [`Effects::screens_output`]; default: the most one output document carries.
    fn output_window(&self) -> u64 {
        crate::config::DEFAULT_OUTPUT_WINDOW_BYTES
    }

    /// OUTPUT-GATE: runs this unit's output gates on the output document its plane stated with the answered
    /// attempt's END (`None`: it stated none, and a gate granted the content cannot decide, so it refuses).
    /// `Err` = refused: the held items are discarded and the refusal is served in their place. Default: allowed.
    fn screen_output<'s>(
        &'s self,
        _output: Option<(Arc<str>, busbar_contract::secure::SecureVec)>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), SessionError>> + Send + 's>>
    {
        Box::pin(std::future::ready(Ok(())))
    }
}

/// Hold sink-time effects until the whole answer has passed the host's checks.
pub(crate) struct Buffered<'a> {
    inner: &'a dyn Effects,
    emits: Owned<Vec<(u64, busbar_contract::secure::SecureVec)>>,
}

fn expected_resource_echo(
    bytes: &[u8],
) -> Result<Option<busbar_plugin_sdk::resource_admission::DescriptorEcho<'_>>, ()> {
    let mut expected = None;
    for rec in busbar_plugin_sdk::records::Records::new(bytes) {
        let rec = rec.map_err(|_| ())?;
        if rec.tag == busbar_plugin_sdk::plane::tag::RESOURCE_ECHO {
            if expected.is_some() {
                return Err(());
            }
            expected =
                Some(busbar_plugin_sdk::resource_admission::echo_record(rec).map_err(|_| ())?);
        }
    }
    Ok(expected)
}

impl<'a> Buffered<'a> {
    pub(crate) fn new(inner: &'a dyn Effects) -> Self {
        Self {
            inner,
            emits: Owned::new(Vec::new()),
        }
    }

    pub(crate) fn release(&self) {
        for (carrier, bytes) in self.emits.take() {
            self.inner.emit(carrier, &bytes);
        }
    }

    /// The one rule of an answer's EMITs (DESIGN-RULING EMIT-AFTER-WRITES, 2A-move + 2A-sec): core
    /// never lets an EMIT of an answer go before that answer's STORE, DELETE and COMMIT are applied
    /// (visible to the next LOOKUP), and a failed write keeps them from ever leaving. An answer that
    /// states such a write keeps its EMITs in its session's `queue` until its session applied it
    /// ([`EmitQueue::after_writes`], `Task::resolve`); the EMITs of a later answer queue behind them,
    /// in answer order, so a line protocol reads them as the plane wrote them; any other answer's leave now.
    pub(crate) fn release_for(&self, answer: &mut Answer, queue: &mut EmitQueue) {
        let emits = self.emits.take();
        if emits.is_empty() {
            return;
        }
        if answer.intents.iter().any(writes) {
            answer.emits = Some(queue.push(Slot::Waiting(emits)));
        } else if queue.slots.is_empty() {
            for (carrier, bytes) in emits {
                self.inner.emit(carrier, &bytes);
            }
        } else {
            queue.push(Slot::Ready(emits));
        }
    }
}

/// A STORE, DELETE or COMMIT: a write an answer's EMITs wait for ([`Buffered::release_for`]).
fn writes(intent: &Intent) -> bool {
    matches!(
        intent,
        Intent::Store { .. } | Intent::Delete { .. } | Intent::Commit { .. }
    )
}

type Emits = Vec<(u64, busbar_contract::secure::SecureVec)>;

/// One answer's EMITs in its session's [`EmitQueue`].
#[derive(Debug)]
enum Slot {
    /// Behind its answer's writes, not yet applied.
    Waiting(Emits),
    /// Free to leave once every slot ahead of it has.
    Ready(Emits),
    /// Its answer's write failed: these never leave.
    Dropped,
}

/// An answer's place in its session's [`EmitQueue`]: its EMITs wait there for its writes.
#[derive(Debug, Clone, Copy)]
pub(crate) struct EmitTicket(u64);

/// A session's EMITs held behind a write, in answer order ([`Buffered::release_for`]): an EMIT leaves
/// only once every answer's EMITs ahead of it have left or were dropped.
#[derive(Debug, Default)]
pub(crate) struct EmitQueue {
    /// The ticket of `slots[0]`.
    front: u64,
    slots: std::collections::VecDeque<Slot>,
}

impl EmitQueue {
    fn push(&mut self, slot: Slot) -> EmitTicket {
        let ticket = EmitTicket(self.front + u64::try_from(self.slots.len()).unwrap_or(u64::MAX));
        self.slots.push_back(slot);
        ticket
    }

    /// `ticket`'s answer had its writes resolved: its EMITs are ready when every write was applied
    /// (`written`), else dropped unsent; then every ready slot at the front leaves through `effects`,
    /// in order. `None`: the answer held no EMIT. A site that never applies an answer's writes (a probe,
    /// a message session's relay) settles its ticket at once as not written, so the session's later
    /// EMITs never wait on it.
    pub(crate) fn after_writes(
        &mut self,
        ticket: Option<EmitTicket>,
        written: bool,
        effects: &dyn Effects,
    ) {
        let Some(EmitTicket(at)) = ticket else {
            return;
        };
        let waiting = usize::try_from(at.wrapping_sub(self.front))
            .ok()
            .and_then(|at| self.slots.get_mut(at))
            .filter(|slot| matches!(**slot, Slot::Waiting(_)));
        if let Some(slot) = waiting {
            match (std::mem::replace(slot, Slot::Dropped), written) {
                (Slot::Waiting(emits), true) => *slot = Slot::Ready(emits),
                (Slot::Waiting(emits), false) => tracing::warn!(
                    dropped = emits.len(),
                    "an answer's EMITs were dropped: its writes were not applied"
                ),
                _ => {}
            }
        }
        while matches!(self.slots.front(), Some(Slot::Ready(_) | Slot::Dropped)) {
            if let Some(Slot::Ready(emits)) = self.slots.pop_front() {
                for (carrier, bytes) in emits {
                    effects.emit(carrier, &bytes);
                }
            }
            self.front += 1;
        }
    }
}

impl Effects for Buffered<'_> {
    fn admission_owner(&self) -> Option<&Arc<super::port_admission::Pending>> {
        self.inner.admission_owner()
    }
    fn data(&self) -> Option<&Arc<crate::auth::native_data::NativeDataPending>> {
        self.inner.data()
    }
    fn admission(&self) -> Option<&super::port_admission::Pending> {
        self.inner.admission()
    }
    fn render_request(&self) -> Option<&crate::limits::process_admission::RequestLease> {
        self.inner.render_request()
    }
    fn issued_member(&self) -> Option<&str> {
        self.inner.issued_member()
    }
    fn invocation(&self) -> Option<&crate::host_services::InvocationContext> {
        self.inner.invocation()
    }

    fn emit(&self, carrier: u64, bytes: &[u8]) {
        self.emits.with(|emits| emits.push((carrier, bytes.into())));
    }
}

/// The core's requested session end, before request cancellation and transport close.
#[derive(Clone, Copy, Debug)]
pub struct SessionEnding {
    pub reason: u32,
    pub remaining: std::time::Duration,
}

/// Wait for a core end without treating a dropped sender as an ending reason.
pub(super) async fn core_ending(effects: &dyn Effects) -> SessionEnding {
    if let Some(mut ending) = effects.client().and_then(|sink| sink.ending()) {
        let requested = match ending.wait_for(Option::is_some).await {
            Ok(value) => *value,
            Err(_) => None,
        };
        if let Some(requested) = requested {
            return requested;
        }
    }
    std::future::pending().await
}

/// The client side of a streamed reply, handed items in the plane's order.
pub trait ClientSink: Send + Sync {
    /// An end requested by core. The session writes its last allowed items before settling.
    fn ending(&self) -> Option<tokio::sync::watch::Receiver<Option<SessionEnding>>> {
        None
    }

    /// Takes `items` from the front, in order, as the client side has room for them. `Pending` (with `cx`'s waker
    /// kept) while it has none: the session task waits there, which is the back-pressure; the items not yet taken
    /// stay in `items`. `Ready(true)` once every item was taken; `Ready(false)` = the client went away: nothing
    /// more is wanted, and the far end is let go.
    fn poll_items(&self, cx: &mut Context<'_>, items: &mut Vec<ToClient>) -> Poll<bool>;

    /// The caller's messages after an upgrade (§12.27): `Some` only on the client side of an upgrade
    /// request's hand-over. With it, a session whose plane commits with RESPOND(101) is relayed as a message
    /// session ([`super::port_duplex`]); without it (every other request) no session carries a message.
    fn messages(&self) -> Option<&super::port_duplex::ClientMessages> {
        None
    }

    /// THE ROUTE STEP, as the walk takes it (ONE-PATH Route; UD-34): told `None` when the
    /// session's walk begins and again when an attempt fails, and `Some(member)` (the member's
    /// operator name, never its address or credential) just before an attempt's answer is fed to
    /// the plane, so a head written after it is that member's answer. A request that never reaches
    /// the walk (refused at admission, or answered by its plane alone) tells nothing. Default: not
    /// kept.
    fn routed(&self, _member: Option<&str>) {}

    /// THE CORE-DECIDED END of this client side, where it has one: fired when core ends the
    /// request itself (its key revoked, disabled, rotated or expired, a drain, a deadline, its
    /// connection gone). A session waiting on its far end lets the far end go when it fires, as
    /// when the client went away, so the unit settles at the cut, billed the usage its plane
    /// stated before it, and not when the far end next speaks. Default: none (the session learns
    /// the client is gone only at its next item).
    fn cut(&self) -> Option<tokio_util::sync::CancellationToken> {
        None
    }
}

/// A running session goes on only while its unit is within budget: once the money cut the unit at its spend
/// ceiling ([`Effects::budget_cut`]) the session ends here, refused `R_BUDGET` (as a selected attempt's
/// running checkpoint is), so nothing after the crossing report is served or billed. The usage accepted up
/// to and including that report bills once, through the session's `Failed` end (P087B).
///
/// # Errors
/// `CoreRefused(R_BUDGET)` once the unit was cut.
pub fn within_budget(effects: &dyn Effects) -> Result<(), SessionError> {
    if effects.budget_cut() {
        return Err(SessionError::CoreRefused(
            busbar_plugin_sdk::fail::refused::R_BUDGET,
        ));
    }
    Ok(())
}

/// Hands `items` to the effects' [`ClientSink`] when it has one (leaving `items` empty), else keeps them.
/// `false` = the client went away.
pub async fn hand_out(effects: &dyn Effects, items: &mut Vec<ToClient>) -> bool {
    for item in items.iter() {
        if let ToClient::Head { status, .. } = item {
            effects.response(*status);
        }
    }
    match effects.client() {
        Some(sink) if !items.is_empty() => {
            let taken = std::future::poll_fn(|cx| sink.poll_items(cx, items)).await;
            items.clear();
            taken
        }
        _ => true,
    }
}

/// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md sections 3, 4): what a unit whose selection holds an output gate has
/// stated of what it hands the client, one window at a time: the upstream reply's held items
/// (`port_upstream`), and every other path's items as they go out ([`screen_out`]). Empty until a plane
/// states OUTPUT; a unit without an output gate never touches it.
#[derive(Default)]
pub struct OutputWindow {
    /// The window's output document: the previous window's last OUTPUT (the overlap), then every OUTPUT the
    /// plane stated with the held items, concatenated in order (busbar-plugin-sdk `kinds/plane.rs` OUTPUT).
    document: Option<(Arc<str>, busbar_contract::secure::SecureVec)>,
    /// The length of the last OUTPUT appended (the tail of `document`): the next window's overlap.
    last: usize,
    /// The plane stated an OUTPUT in this window; a window without one is screened as no document (refused).
    stated: bool,
    /// The plane said it handed out content in this window that its OUTPUT does not state (OUTPUT_UNREAD):
    /// without the selected route's explicit permission the window is refused, whatever it stated.
    unread: bool,
    /// The client bytes (BODY, MSG) held in this window, over the held items up to `counted`.
    held: u64,
    pub(super) counted: usize,
    /// The END was screened, or a window was refused in-stream: what is left goes out as it comes.
    pub(super) ended: bool,
    /// A window was refused in-stream: nothing more is read or screened.
    pub(super) refused: bool,
    /// A screened window went to the client (its head is out): a later refusal can no longer be a fresh
    /// response.
    pub(super) released: bool,
}

impl std::fmt::Debug for OutputWindow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OutputWindow")
            .field("stated", &self.stated)
            .field("unread", &self.unread)
            .field("released", &self.released)
            .finish_non_exhaustive()
    }
}

impl OutputWindow {
    /// One OUTPUT the plane stated with the client records of its answer.
    pub(super) fn state(
        &mut self,
        content_type: Arc<str>,
        bytes: busbar_contract::secure::SecureVec,
    ) {
        self.stated = true;
        self.last = bytes.len();
        match &mut self.document {
            Some((_, document)) => document.extend_from_slice(bytes.as_slice()),
            None => self.document = Some((content_type, bytes)),
        }
    }

    /// The plane said an answer in this window hands out content its OUTPUT does not state (OUTPUT_UNREAD).
    pub(super) fn said_unread(&mut self) {
        self.unread = true;
    }

    /// What one answer stated of its client content: its OUTPUT, and OUTPUT_UNREAD.
    pub(super) fn take(&mut self, answer: &mut Answer) {
        if let Some((content_type, bytes)) = answer.output.take() {
            self.state(content_type, bytes);
        }
        self.unread |= std::mem::take(&mut answer.unread);
    }

    /// The client bytes this window holds, counting only the items held since the last count.
    pub(super) fn held(&mut self, client: &[ToClient]) -> u64 {
        for item in client.get(self.counted..).unwrap_or_default() {
            let bytes = match item {
                ToClient::Body(bytes) | ToClient::Msg { bytes, .. } => bytes.len(),
                _ => 0,
            };
            self.held = self
                .held
                .saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX));
        }
        self.counted = client.len();
        self.held
    }

    /// What is left of the client items once the released ones were handed on: counted already.
    pub(super) fn handed(&mut self, client: &[ToClient]) {
        self.counted = client.len();
    }

    /// Apply the selected route's unread policy to this window. Permission covers only explicitly
    /// declared unread content: any stated text still reaches the gates, and undeclared content refuses.
    pub(super) async fn screen(
        &mut self,
        effects: &dyn Effects,
        end: bool,
    ) -> Result<(), SessionError> {
        if self.unread && effects.allow_unread_output() {
            self.unread = false;
            if !self.stated {
                // Consume this window, including its overlap, without inventing a text document.
                drop(self.cut(end));
                return Ok(());
            }
        }
        effects.screen_output(self.cut(end)).await
    }

    /// Close the window for its gates: its document (`None` when the plane stated no OUTPUT in it, or said it
    /// handed out content it did not state, which the gates refuse), the last OUTPUT kept to lead the next
    /// window unless this one ends the attempt.
    pub(super) fn cut(
        &mut self,
        end: bool,
    ) -> Option<(Arc<str>, busbar_contract::secure::SecureVec)> {
        self.held = 0;
        self.ended = end;
        let unread = std::mem::take(&mut self.unread);
        let stated = std::mem::take(&mut self.stated) && !unread;
        let document = self.document.take();
        if !end {
            if let Some((content_type, document)) = &document {
                let tail = &document.as_slice()[document.len().saturating_sub(self.last)..];
                if !tail.is_empty() {
                    self.document = Some((content_type.clone(), tail.into()));
                }
            }
        }
        document.filter(|_| stated)
    }
}

/// Whether a client item is content an output gate screens (BODY, MSG). A head, trailers and the END are
/// core's framing, not content.
pub(super) fn content(item: &ToClient) -> bool {
    matches!(item, ToClient::Body(_) | ToClient::Msg { .. })
}

/// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md section 4, fail closed): the client items `new` that a path other than
/// the upstream reply's window (a local answer, a command, a carrier's message, a duplex message, the END
/// answer) is about to hand out on a unit whose selection holds an output gate pass its output gates first,
/// as one window of what `window` was stated for them. Items with no content (heads, trailers, the END)
/// pass unscreened. Unless explicitly allowed by this route, content declared OUTPUT_UNREAD is
/// screened as no document: the gates refuse it. Missing OUTPUT without OUTPUT_UNREAD always refuses. `Err` = refused; the caller drops `new`. A unit without an
/// output gate screens nothing.
pub(super) async fn screen_out(
    effects: &dyn Effects,
    window: &mut OutputWindow,
    new: &[ToClient],
) -> Result<(), SessionError> {
    if !effects.screens_output() || !new.iter().any(content) {
        return Ok(());
    }
    window.screen(effects, false).await
}

/// OUTPUT-GATE-SESSIONS (pm/OUTPUT-GATE-DESIGN.md section 3, sessions; section 2.5): a live session (a message
/// session, a held carrier session) whose output gate refused what it stated ends here, policy blocked. The
/// refused items were dropped by the caller. A plane that states D_ENDING is told why (`P_ENDING`,
/// END_POLICY_BLOCKED) once; its last to-client items pass the same gates as one more window and are
/// returned to be written only when they are allowed (a refusal, a failed or timed-out gate drops them:
/// fail closed). Empty: nothing more is written before the end.
pub(super) async fn policy_end<K: Calls + ?Sized>(
    task: &mut Task<'_, K>,
    window: &mut OutputWindow,
    effects: &dyn Effects,
) -> Vec<ToClient> {
    let Some(mut last) = task.ending(busbar_plugin_sdk::plane::END_POLICY_BLOCKED, effects) else {
        return Vec::new();
    };
    // The refused window never reached the client. Its overlap must not become part of the
    // plane's final message: that message is a new output unit screened on its own facts.
    *window = OutputWindow::default();
    window.take(&mut last);
    match screen_out(effects, window, &last.client).await {
        Ok(()) => last.client,
        Err(_) => Vec::new(),
    }
}

/// What a deferred FORWARD may carry from the answer's intents (IF plane.rs `piece`, round 18): the writes core
/// applies before its next call (STORE, DELETE, COMMIT) and the HANDLE they run in. Every other intent is one
/// core resolves and answers with a piece, which a forwarded answer has no place for.
fn beside_forward(intent: &Intent) -> bool {
    matches!(
        intent,
        Intent::Store { .. }
            | Intent::Delete { .. }
            | Intent::Commit { .. }
            | Intent::Handle { .. }
    )
}

/// The intents a deferred FORWARD carries: those [`beside_forward`] allows and, before the client response began,
/// ONE WORK_OPEN, held with the writes and made at the one admission on that walk (ruling XD-REC259 (a), c1: a
/// continuation's walk is known only after its LOOKUP). After the response the FORWARD carries no WORK_OPEN.
fn forward_carries(intents: &[Intent], responded: bool) -> bool {
    let open = |intent: &Intent| matches!(intent, Intent::Work { op: WORK_OPEN, .. });
    intents.iter().filter(|intent| open(intent)).count() <= usize::from(!responded)
        && intents
            .iter()
            .all(|intent| beside_forward(intent) || open(intent))
}

/// The once rules of one session.
#[derive(Debug, Default)]
pub struct Once {
    forwarded: bool,
    /// The session was opened on a target core named (`probe`): its exchanges have one without a FORWARD.
    targeted: bool,
    responded: bool,
    ended: bool,
    /// The session's translation was counted (`busbar_translations_total`, once per session, STREAMS-P3 s2.9).
    translated: bool,
    /// What the session's route says of media sessions, read once when the session begins ([`Once::media`]).
    media: MediaRule,
    /// The client exchanges whose offers the session accepted (RV_ACCEPT), in order.
    media_accepted: Vec<u32>,
    /// The session's datagram legs opened by `mirror`: (exchange, the accepted client exchange it names).
    media_legs: Vec<(u32, u64)>,
    /// The route the session serves ([`Self::media`]'s rule is its): the route its refusal row names.
    media_route: u32,
    /// The static why of the media refusal that dropped the session, until its row is written on the
    /// session's books (`Task::take_media_refusal`).
    media_refused: Option<&'static str>,
    /// Exchange 0's reply as core fed it to the plane ([`Once::walk_piece`]): what a DATA unit's
    /// issue after it is judged on.
    walk: Walk,
    /// A DATA unit's session issued its one credential ([`Once::data_issue`]).
    issued: bool,
    /// The session holds an accepted media bridge (an exchange it accepted an offer on whose bridge is still
    /// held), as its task saw it before the plane's current call ([`Task::piece`]).
    bridge_held: bool,
    /// The session's one FORWARD came after its client response was complete ([`Once::answers_first`]).
    answered_first: bool,
    /// MEDIA-ANSWER-FIRST (INTERFACE-MOVE row 25): the walk the session's accept stated beside it, read once
    /// ([`Task::accept_walk`]); its admission and its deferred FORWARD are that walk.
    accept_walk: Option<super::port_upstream::Wants>,
}

impl Once {
    /// The media-session gate of one answer, on every session whatever its unit: its RENDEZVOUS intents and
    /// the datagram legs (CARRIER_DATAGRAM exchanges) it opens, judged by the route's [`MediaRule`]. `Err` is
    /// the static why of the refusal, never a value of the answer; a refused answer commits nothing.
    ///
    /// - Declared: at most `accepts` RV_ACCEPT in the whole session; RV_REMOTE only with MS_REMOTE, after an
    ///   accept (in intent order), for an exchange opened CARRIER_DATAGRAM whose opening is `mirror` = an
    ///   accepted client exchange. A datagram leg needs MS_REMOTE (a dialled leg exists for its far end's
    ///   answer); its `mirror` must name an accepted exchange, and with MS_MIRROR_ONLY it may open by nothing
    ///   else. Any other flag word is refused.
    /// - Closed: no RENDEZVOUS and no datagram leg at all.
    ///
    /// A rendezvous is an opaque write to the pending screen either way, so it runs only once the unit is
    /// admitted (`HeldWrites::hold`).
    fn media(&mut self, intents: &[Intent], exchanges: &[UpExchange]) -> Result<(), &'static str> {
        let stated = intents
            .iter()
            .any(|intent| matches!(intent, Intent::Rendezvous { .. }));
        let legs_opened = exchanges
            .iter()
            .any(|exchange| exchange.carrier == busbar_plugin_sdk::plane::CARRIER_DATAGRAM);
        if !stated && !legs_opened {
            return Ok(());
        }
        let policy = match self.media {
            MediaRule::Closed => return Err("the route declares no media session"),
            MediaRule::Declared(policy) => policy,
        };
        // Commit on success: what a refused answer added is taken back.
        let (accepted, legs) = (self.media_accepted.len(), self.media_legs.len());
        let judged = self.media_declared(policy, intents, exchanges);
        if judged.is_err() {
            self.media_accepted.truncate(accepted);
            self.media_legs.truncate(legs);
        }
        judged
    }

    /// [`Self::media`] on a declared route: the answer's accepts and legs are added to the session's as they
    /// are judged; the caller takes them back on `Err`.
    fn media_declared(
        &mut self,
        policy: busbar_ports::plane::RouteMedia,
        intents: &[Intent],
        exchanges: &[UpExchange],
    ) -> Result<(), &'static str> {
        use busbar_plugin_sdk::plane::{
            CARRIER_DATAGRAM, MS_MIRROR_ONLY, MS_REMOTE, RV_ACCEPT, RV_REMOTE,
        };
        let remote_leg = policy.flags & MS_REMOTE != 0;
        let accepts = usize::try_from(policy.accepts).unwrap_or(usize::MAX);
        for intent in intents {
            let Intent::Rendezvous {
                exchange, flags, ..
            } = intent
            else {
                continue;
            };
            match *flags {
                RV_ACCEPT if self.media_accepted.len() < accepts => {
                    self.media_accepted.push(*exchange);
                }
                RV_ACCEPT => return Err("the answer states more accepts than the route declares"),
                RV_REMOTE if !remote_leg => return Err("the route declares no remote leg"),
                RV_REMOTE if self.media_accepted.is_empty() => {
                    return Err("the answer states a remote answer before any accept")
                }
                RV_REMOTE => {}
                _ => return Err("the answer states a rendezvous flag word the route cannot take"),
            }
        }
        for leg in exchanges
            .iter()
            .filter(|exchange| exchange.carrier == CARRIER_DATAGRAM)
        {
            if !remote_leg {
                return Err("the route declares no remote leg");
            }
            let opening = leg
                .headers
                .iter()
                .map(|(name, value)| (core::str::from_utf8(name).unwrap_or(""), value.as_slice()));
            match crate::media::resolve(opening) {
                Ok(crate::media::DialOpening::Mirror(of)) => {
                    if !self
                        .media_accepted
                        .iter()
                        .any(|client| u64::from(*client) == of)
                    {
                        return Err("a datagram leg mirrors no accepted offer");
                    }
                    self.media_legs.push((leg.id, of));
                }
                // An opening a dial cannot read is the plane task's FAULT downstream; on a mirror-only route it
                // is refused here first, as lines are.
                _ if policy.flags & MS_MIRROR_ONLY != 0 => {
                    return Err("a datagram leg on a mirror-only route opens by lines")
                }
                _ => {}
            }
        }
        let leg_of = |exchange: u32| self.media_legs.iter().any(|(leg, _)| *leg == exchange);
        if intents.iter().any(|intent| {
            matches!(intent, Intent::Rendezvous { exchange, flags, .. }
                if *flags == RV_REMOTE && !leg_of(*exchange))
        }) {
            return Err("a remote answer names no leg that mirrors the accepted offer");
        }
        Ok(())
    }

    fn forward(&mut self, origin: Origin, here: &Answer) -> Result<(), Violation> {
        if !matches!(origin, Origin::Request | Origin::Piece(FROM_CORE)) {
            return Err(Violation::ForwardOutOfPlace(origin));
        }
        if self.forwarded || here.forward.is_some() {
            return Err(Violation::SecondForward);
        }
        if !here.client.is_empty() || here.head.is_some() {
            return Err(Violation::LateForward);
        }
        if self.responded && !self.answers_first(origin) {
            return Err(Violation::LateForward);
        }
        self.answered_first = self.responded;
        self.forwarded = true;
        Ok(())
    }

    /// Answer first (IF plane.rs `piece`, deferred FORWARD after the response, MEDIA-ANSWER-FIRST R1): a FORWARD
    /// after the client response began is late, except the session's one deferred FORWARD in a
    /// `piece(FROM_CORE)` answer once that response has been ended, while the session holds an accepted
    /// rendezvous exchange that is still open (a held bridge). Keyed on the session's state alone: an accept is
    /// only ever driven on a route that declares it (`Once::media`). Its walk then runs as after any deferred
    /// FORWARD, with the client response already complete: any later to-client record is
    /// [`Violation::AfterEnd`].
    fn answers_first(&self, origin: Origin) -> bool {
        origin == Origin::Piece(FROM_CORE) && self.ended && self.bridge_held
    }

    fn respond(&mut self, here: &Answer) -> Result<(), Violation> {
        if self.ended {
            return Err(Violation::AfterEnd);
        }
        if here.forward.is_some() {
            return Err(Violation::LateForward);
        }
        if here.attempt_fails() {
            return Err(Violation::AttemptWithResponse);
        }
        self.responded = true;
        Ok(())
    }
}

/// Exchange 0's reply as core fed it to the plane ([`Once::walk_piece`]): nothing yet, its head (its
/// status), its head and then its END, or failed (P_ERROR, or the walk exhausted). A later
/// attempt's head starts it over.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum Walk {
    #[default]
    Unanswered,
    Head(u16),
    Ended(u16),
    Failed,
}

/// The status a far end's head piece states (its H_STATUS); `None` when it states none readable.
fn head_status(bytes: &[u8]) -> Option<u16> {
    use busbar_plugin_sdk::records::{tag, Records, U32Rec};
    Records::new(bytes)
        .filter_map(Result::ok)
        .find(|rec| rec.tag == tag::H_STATUS)
        .and_then(|rec| rec.pod::<U32Rec>().ok())
        .and_then(|status| u16::try_from(status.value).ok())
}

/// Who a DATA unit's issue is judged for ([`Once::data_issue`]).
pub(crate) struct IssueCaller<'a> {
    /// The unit's identity is one its route's chain verified and it holds its own seat at its
    /// instance's ticket desk: not anonymous, not admitted on a ticket, not delegated
    /// ([`crate::auth::native_data::NativeDataPending::issues_as_itself`]).
    pub(crate) own_seat: bool,
    /// The session is a message session (an upgrade request's).
    pub(crate) messages: bool,
    /// The unit's verified subject: what the audit row names.
    pub(crate) principal: &'a str,
}

impl Once {
    /// What core feeds the plane says of exchange 0's reply ([`Walk`]): its head (its status), its
    /// END, its failure (P_ERROR); the walk exhausted (P_EXHAUSTED from core) fails it. Pieces of
    /// any other exchange say nothing of it.
    fn walk_piece(&mut self, from: u32, exchange: u32, flags: u32, bytes: &[u8]) {
        use busbar_plugin_sdk::plane::{P_END, P_ERROR, P_EXHAUSTED, P_HEAD};
        if from == FROM_CORE {
            if flags & P_EXHAUSTED != 0 {
                self.walk = Walk::Failed;
            }
            return;
        }
        if from != FROM_UPSTREAM || exchange != 0 {
            return;
        }
        if flags & P_ERROR != 0 {
            self.walk = Walk::Failed;
            return;
        }
        if flags & P_HEAD != 0 {
            self.walk = head_status(bytes).map_or(Walk::Failed, Walk::Head);
        }
        if let (true, Walk::Head(status)) = (flags & P_END != 0, self.walk) {
            self.walk = Walk::Ended(status);
        }
    }

    /// Whether a DATA unit drives the I_ISSUE_FOR_RESOURCE of one answer. An answer stating none is
    /// untouched. Taken: one issue in the whole session, for a caller its route's chain verified
    /// that holds its own ticket-desk seat ([`IssueCaller::own_seat`]), on a session that is no
    /// message session, after the session's FORWARD, once exchange 0's reply answered 2xx and
    /// ended, in an answer that fails no attempt. Anything else is refused: its audit row and its
    /// count are written to `audit` ([`super::port_intents::record_issue`], outcome
    /// `not_trusted`), and the caller is answered core's not-trusted refusal. A taken issue is
    /// still core's own judgement ([`super::port_intents::Resolver`]: the grant of the very
    /// resource, the requesting unit's own seat, the issuer key and its ticket quota), recorded
    /// there.
    fn data_issue(
        &mut self,
        answer: &Answer,
        caller: &IssueCaller<'_>,
        audit: &dyn super::AuditSink,
    ) -> bool {
        let mut issues = answer.intents.iter().filter_map(|intent| match intent {
            Intent::Issue { resource, .. } => Some(*resource),
            _ => None,
        });
        let Some(first) = issues.next() else {
            return true;
        };
        let refused = if caller.messages {
            Some("message_session")
        } else if !caller.own_seat {
            Some("unverified_caller")
        } else if self.issued || issues.next().is_some() {
            Some("second_issue")
        } else if !self.forwarded {
            Some("before_forward")
        } else if answer.attempt_fails() {
            Some("failed_upstream")
        } else {
            match self.walk {
                Walk::Ended(status) if (200..300).contains(&status) => None,
                Walk::Unanswered | Walk::Head(_) => Some("before_outcome"),
                Walk::Ended(_) | Walk::Failed => Some("failed_upstream"),
            }
        };
        let Some(reason) = refused else {
            self.issued = true;
            return true;
        };
        super::port_intents::record_issue(
            audit,
            &super::port_intents::IssueRecord {
                resource: answer.lent.text(first),
                principal: caller.principal,
                outcome: super::port_intents::ISSUE_NOT_TRUSTED,
                reason,
            },
        );
        false
    }
}

impl Answer {
    /// An answer to a `piece` that named `exchange`: a body-only answer belongs to it.
    pub(crate) fn for_exchange(exchange: u32) -> Self {
        Self {
            default_exchange: exchange,
            ..Self::default()
        }
    }

    /// Where this answer's EMITs wait for its writes, taken once, for its session to let them go after them.
    pub(crate) fn emit_ticket(&mut self) -> Option<EmitTicket> {
        self.emits.take()
    }

    fn begin_exchange(&mut self, id: u32) -> usize {
        self.exchanges.push(UpExchange {
            id,
            ..UpExchange::default()
        });
        let at = self.exchanges.len() - 1;
        self.up_open = Some(at);
        at
    }

    fn open_exchange(&mut self) -> usize {
        match self.up_open {
            Some(at) => at,
            None => self.begin_exchange(self.default_exchange),
        }
    }

    fn has_client(&self) -> bool {
        !self.client.is_empty() || self.head.is_some() || self.trailers.is_some()
    }

    /// An ATTEMPT that fails the attempt (RETRY, HARD, DECLINE): no to-client record may accompany it.
    fn attempt_fails(&self) -> bool {
        self.attempt
            .as_ref()
            .is_some_and(|a| a.verdict >= ATT_RETRY && a.verdict != ATT_RELAY)
    }

    fn flush_head(&mut self) {
        if let Some((status, fields)) = self.head.take() {
            self.client.push(ToClient::Head { status, fields });
        }
    }

    fn flush_trailers(&mut self) {
        if let Some(fields) = self.trailers.take() {
            self.client.push(ToClient::Trailers(fields));
        }
    }

    /// Decodes one sink item. The first violation is kept and later items are still read, so the sink always
    /// returns normally.
    pub fn take(
        &mut self,
        out: &PlaneOut<'_>,
        origin: Origin,
        once: &mut Once,
        effects: &dyn Effects,
    ) {
        if let Err(v) = self.place(out, origin, once, effects) {
            self.violation.get_or_insert(v);
        }
    }

    fn place(
        &mut self,
        out: &PlaneOut<'_>,
        origin: Origin,
        once: &mut Once,
        effects: &dyn Effects,
    ) -> Result<(), Violation> {
        if origin == Origin::Channel {
            match out {
                PlaneOut::Channel { carrier, .. }
                    if *carrier == busbar_plugin_sdk::plane::CARRIER_STDIO
                        && self.intents.is_empty() => {}
                PlaneOut::Fact(_, _) => {}
                _ => return Err(Violation::BadRecords),
            }
        }
        match *out {
            PlaneOut::SelectedResource(selected) => {
                if origin != Origin::Upstream {
                    return Err(Violation::BadRecords);
                }
                self.preparation.selected(selected)?;
            }
            PlaneOut::PreparedEstimates(estimates) => {
                if origin != Origin::Upstream {
                    return Err(Violation::BadRecords);
                }
                self.preparation.estimates(estimates)?;
            }
            PlaneOut::AttemptUsage(_) => {
                if !matches!(origin, Origin::Piece(FROM_UPSTREAM) | Origin::End)
                    || (matches!(origin, Origin::Piece(_)) && self.default_exchange != 0)
                    || self.attempt_end.is_some()
                {
                    return Err(Violation::BadRecords);
                }
                self.attempt_usage = true;
            }
            PlaneOut::AttemptUsageEnd(end) => {
                if !matches!(origin, Origin::Piece(FROM_UPSTREAM) | Origin::End)
                    || (matches!(origin, Origin::Piece(_)) && self.default_exchange != 0)
                    || self.attempt_end.replace(end).is_some()
                {
                    return Err(Violation::BadRecords);
                }
            }
            PlaneOut::ResourceEcho(echo) => {
                if origin != Origin::Upstream || self.resource_echo.is_some() {
                    return Err(Violation::BadRecords);
                }
                self.resource_echo = Some(ResourceEcho {
                    invocation: echo.invocation,
                    generation: echo.generation,
                    route: echo.route,
                    descriptor: echo.descriptor,
                    instance: echo.instance.into(),
                });
            }
            PlaneOut::Respond { status } => {
                once.respond(self)?;
                self.up_open = None;
                self.flush_head();
                self.head = Some((status, Vec::new()));
            }
            PlaneOut::Header(name, value) => {
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "each copy is one record of a plane answer that was read whole, before this sink is called, under the plane instance's per-call max_out (plugin-loader/src/chains.rs Registry::max_out_of: D_MAX_OUT clamped at Ceilings::max_out_plane = limits.request_body_max_bytes, default DEFAULT_REQUEST_BODY_MAX_BYTES 32 MiB, at most REQUEST_BODY_MAX_BYTES_CEIL 1 GiB, busbar-kernel/src/config/limits.rs; refused past it on every grow, busbar-plugin-abi/src/host_side/out_bufs.rs HostOut::room): the owned items are at most the held answer's size"
                    )
                )]
                let pair = (name.as_bytes().to_vec(), value.to_vec());
                if let Some(trailers) = self.trailers.as_mut() {
                    trailers.push(pair);
                } else if let Some(open) = self.up_open {
                    self.exchanges[open].headers.push(pair);
                } else if let Some((_, fields)) = self.head.as_mut() {
                    fields.push(pair);
                } else {
                    // A header with no response to carry it: the adapter's order check refuses this; core
                    // keeps what it was told rather than inventing a head.
                    self.later = true;
                }
            }
            PlaneOut::Body(bytes) => {
                once.respond(self)?;
                self.up_open = None;
                self.flush_head();
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "each copy is one record of a plane answer that was read whole, before this sink is called, under the plane instance's per-call max_out (plugin-loader/src/chains.rs Registry::max_out_of: D_MAX_OUT clamped at Ceilings::max_out_plane = limits.request_body_max_bytes, default DEFAULT_REQUEST_BODY_MAX_BYTES 32 MiB, at most REQUEST_BODY_MAX_BYTES_CEIL 1 GiB, busbar-kernel/src/config/limits.rs; refused past it on every grow, busbar-plugin-abi/src/host_side/out_bufs.rs HostOut::room): the owned items are at most the held answer's size"
                    )
                )]
                self.client.push(ToClient::Body(bytes.to_vec()));
            }
            PlaneOut::Msg { flags, bytes } => {
                once.respond(self)?;
                self.up_open = None;
                self.flush_head();
                self.client.push(ToClient::Msg {
                    flags,
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "each copy is one record of a plane answer that was read whole, before this sink is called, under the plane instance's per-call max_out (plugin-loader/src/chains.rs Registry::max_out_of: D_MAX_OUT clamped at Ceilings::max_out_plane = limits.request_body_max_bytes, default DEFAULT_REQUEST_BODY_MAX_BYTES 32 MiB, at most REQUEST_BODY_MAX_BYTES_CEIL 1 GiB, busbar-kernel/src/config/limits.rs; refused past it on every grow, busbar-plugin-abi/src/host_side/out_bufs.rs HostOut::room): the owned items are at most the held answer's size"
                        )
                    )]
                    bytes: bytes.to_vec(),
                });
            }
            PlaneOut::Trailers => {
                once.respond(self)?;
                self.up_open = None;
                self.flush_head();
                self.trailers = Some(Vec::new());
            }
            PlaneOut::End => {
                once.respond(self)?;
                self.up_open = None;
                self.flush_head();
                self.flush_trailers();
                self.client.push(ToClient::End);
                once.ended = true;
            }
            PlaneOut::Forward { stream } => {
                once.forward(origin, self)?;
                self.forward = Some(Forward::new(stream));
            }
            PlaneOut::Want(key, value) => {
                // The one want an upstream reply's answer may state is W_NEEDS: the need a failure that
                // continues the walk raises for the later members (kept with its facts).
                let raised = key == W_NEEDS && origin == Origin::Piece(FROM_UPSTREAM);
                if !raised && !matches!(origin, Origin::Request | Origin::Piece(FROM_CORE)) {
                    return Err(Violation::ForwardOutOfPlace(origin));
                }
                let value = fact_val(value);
                match self.forward.as_mut() {
                    Some(forward) => forward.want(key, value),
                    None => self.facts.push((key, value)),
                }
            }
            PlaneOut::Fact(key, value) => self.facts.push((key, fact_val(value))),
            PlaneOut::Conversation(bytes) => {
                self.conversation = Some(busbar_contract::secure::SecureVec::from(bytes));
            }
            PlaneOut::ProjectField(name, value) => self.fields.push((name.into(), value.into())),
            PlaneOut::Content {
                content_type,
                bytes,
            } => {
                self.content = Some((
                    content_type.into(),
                    busbar_contract::secure::SecureVec::from(bytes),
                ));
            }
            PlaneOut::Output {
                content_type,
                bytes,
            } => {
                self.output = Some((
                    content_type.into(),
                    busbar_contract::secure::SecureVec::from(bytes),
                ));
            }
            PlaneOut::OutputUnread => self.unread = true,
            PlaneOut::UsageUnread { reason } => self.usage_unread = Some(reason),
            PlaneOut::Emit { carrier, bytes } => {
                self.emitted = true;
                effects.emit(carrier, bytes);
            }
            PlaneOut::Finish => self.finish = true,
            PlaneOut::UpCarrier { carrier, outbound } => {
                upstream_placed(origin)?;
                // UP_CARRIER opens upstream exchange 0 (an exchange >= 1 is UP_NEW's), whichever exchange the
                // piece it answers named: never the piece's own exchange, which may be a client exchange whose
                // accepted bridge the session holds (a datagram leg dialled there would let that bridge go).
                let at = self.begin_exchange(0);
                self.exchanges[at].carrier = carrier;
                self.exchanges[at].outbound = outbound;
            }
            PlaneOut::UpNew {
                exchange,
                carrier,
                outbound,
            } => {
                upstream_placed(origin)?;
                if exchange == 0 {
                    return Err(Violation::BadExchange);
                }
                if !(once.forwarded || once.targeted) {
                    return Err(Violation::NoTarget);
                }
                let at = self.begin_exchange(exchange);
                self.exchanges[at].carrier = carrier;
                self.exchanges[at].outbound = outbound;
            }
            // T_PROTOCOL (E01): the exchange just opened on CARRIER_DEFAULT rides the carrier whose transport
            // declares this word, read from core's declared table (no word is core's own); a word no assigned
            // transport declares leaves it UNCARRIED, so it is never dialled as the default stream. Stated
            // anywhere but right after its opener on CARRIER_DEFAULT (the adapter's order rule), or twice, it
            // did not read back.
            PlaneOut::UpProtocol(word) => {
                upstream_placed(origin)?;
                let at = self.up_open.ok_or(Violation::BadRecords)?;
                if self.exchanges[at].carrier != busbar_plugin_sdk::plane::CARRIER_DEFAULT {
                    return Err(Violation::BadRecords);
                }
                self.exchanges[at].carrier =
                    crate::config_validate::schemes::carrier_of_protocol(word);
            }
            PlaneOut::UpMethod(method) => {
                upstream_placed(origin)?;
                let at = self.open_exchange();
                self.exchanges[at].method = Some(method.into());
            }
            PlaneOut::UpPath(path) => {
                upstream_placed(origin)?;
                let at = self.open_exchange();
                // A path flagged origin-relative is never replaced: the flag judged the path before it.
                if self.exchanges[at].origin_path {
                    return Err(Violation::BadRecords);
                }
                self.exchanges[at].path = Some(path.into());
            }
            // UP_ORIGIN_PATH (plane revision 2, the UP_ORIGIN_PATH ruling): the exchange's path is origin-relative.
            // Once per exchange, after a path of the one form (`plane::origin_path_ok`); else a plane fault.
            PlaneOut::UpOriginPath => {
                upstream_placed(origin)?;
                let at = self.open_exchange();
                let exchange = &mut self.exchanges[at];
                let formed = exchange
                    .path
                    .as_deref()
                    .is_some_and(|path| busbar_plugin_sdk::plane::origin_path_ok(path.as_bytes()));
                if !formed || core::mem::replace(&mut exchange.origin_path, true) {
                    return Err(Violation::BadRecords);
                }
            }
            PlaneOut::UpScope(scope) => {
                upstream_placed(origin)?;
                let at = self.open_exchange();
                self.exchanges[at].scope = Some(scope.into());
            }
            PlaneOut::UpBody(bytes) => {
                upstream_placed(origin)?;
                let at = self.open_exchange();
                self.exchanges[at].body.extend_from_slice(bytes);
            }
            PlaneOut::UpMsg { flags, bytes } => {
                upstream_placed(origin)?;
                let at = self.open_exchange();
                #[cfg_attr(
                    not(test),
                    expect(
                        clippy::disallowed_methods,
                        reason = "each copy is one record of a plane answer that was read whole, before this sink is called, under the plane instance's per-call max_out (plugin-loader/src/chains.rs Registry::max_out_of: D_MAX_OUT clamped at Ceilings::max_out_plane = limits.request_body_max_bytes, default DEFAULT_REQUEST_BODY_MAX_BYTES 32 MiB, at most REQUEST_BODY_MAX_BYTES_CEIL 1 GiB, busbar-kernel/src/config/limits.rs; refused past it on every grow, busbar-plugin-abi/src/host_side/out_bufs.rs HostOut::room): the owned items are at most the held answer's size"
                    )
                )]
                self.exchanges[at].msgs.push((flags, bytes.to_vec()));
            }
            PlaneOut::UpEnd => {
                upstream_placed(origin)?;
                let at = self.open_exchange();
                self.exchanges[at].end = true;
            }
            PlaneOut::UpCut => {
                upstream_placed(origin)?;
                let at = self.open_exchange();
                self.exchanges[at].cut = true;
            }
            // UP_OPEN: only the `upstream` answer, on exchange 0, once.
            PlaneOut::UpOpen => {
                if origin != Origin::Upstream {
                    return Err(Violation::BadRecords);
                }
                let at = self.open_exchange();
                let exchange = &mut self.exchanges[at];
                if exchange.id != 0 || core::mem::replace(&mut exchange.open, true) {
                    return Err(Violation::BadRecords);
                }
            }
            PlaneOut::ExMsg {
                exchange,
                flags,
                stream,
                bytes,
            } => {
                upstream_placed(origin)?;
                self.ex_msgs.push(ExMsgItem {
                    exchange,
                    flags,
                    stream,
                    #[cfg_attr(
                        not(test),
                        expect(
                            clippy::disallowed_methods,
                            reason = "each copy is one record of a plane answer that was read whole, before this sink is called, under the plane instance's per-call max_out (plugin-loader/src/chains.rs Registry::max_out_of: D_MAX_OUT clamped at Ceilings::max_out_plane = limits.request_body_max_bytes, default DEFAULT_REQUEST_BODY_MAX_BYTES 32 MiB, at most REQUEST_BODY_MAX_BYTES_CEIL 1 GiB, busbar-kernel/src/config/limits.rs; refused past it on every grow, busbar-plugin-abi/src/host_side/out_bufs.rs HostOut::room): the owned items are at most the held answer's size"
                        )
                    )]
                    bytes: bytes.to_vec(),
                });
            }
            PlaneOut::Usage {
                class,
                amount,
                scale,
                source,
            } => self.usage.push(UsageItem {
                class: class.into(),
                amount,
                scale,
                source,
            }),
            PlaneOut::Expect {
                class,
                amount,
                scale,
            } => {
                if !matches!(origin, Origin::Request | Origin::Piece(FROM_CORE)) {
                    return Err(Violation::ForwardOutOfPlace(origin));
                }
                self.expects.push(ExpectItem {
                    class: class.into(),
                    amount,
                    scale,
                });
            }
            PlaneOut::Attempt {
                verdict,
                class,
                retry_after_s,
                reason,
            } => {
                if !(ATT_OK..=ATT_DECLINE).contains(&verdict) {
                    return Err(Violation::BadAttempt);
                }
                let placed = match origin {
                    Origin::Upstream | Origin::Probe => true,
                    Origin::Piece(FROM_UPSTREAM) => verdict != ATT_DECLINE,
                    _ => false,
                };
                if !placed {
                    return Err(Violation::AttemptOutOfPlace(origin));
                }
                if verdict >= ATT_RETRY && verdict != ATT_RELAY && self.has_client() {
                    return Err(Violation::AttemptWithResponse);
                }
                self.attempt = Some(AttemptItem {
                    verdict,
                    class,
                    retry_after_s,
                    reason: reason.into(),
                });
            }
            PlaneOut::Audit {
                verdict,
                action,
                resource,
            } => {
                if !matches!(verdict, AUDIT_APPLIED | AUDIT_REJECTED | AUDIT_DEGRADED)
                    || action.is_empty()
                {
                    return Err(Violation::BadAudit);
                }
                self.audits.push(AuditRow {
                    verdict,
                    action: action.into(),
                    resource: resource.into(),
                });
            }
            PlaneOut::IssueForResource {
                check,
                flags,
                ttl_s,
                resource,
                record,
            } => {
                let lent = &mut self.lent;
                let resource = lent.put(resource.as_bytes());
                let record = record.map(|r| lent.put(r));
                self.intents.push(Intent::Issue {
                    check,
                    flags,
                    ttl_s,
                    resource,
                    record,
                });
            }
            PlaneOut::Rendezvous {
                exchange,
                flags,
                description,
            } => self.intents.push(Intent::Rendezvous {
                exchange,
                flags,
                description: self.lent.put(description.as_bytes()),
            }),
            // RUN-ONCE: the answer's USAGE rows are moved onto it when the answer is checked
            // (`port_intents::route_run_usage`).
            PlaneOut::RunUsage(run) => self.intents.push(Intent::RunUsage {
                run: self.lent.put(run.run.as_bytes()),
                evidence: run.evidence,
                rows: Vec::new(),
            }),
            PlaneOut::Sight {
                party,
                catalog,
                items,
            } => {
                for rec in items {
                    let (_, digest) = rec
                        .and_then(|rec| rec.pair())
                        .map_err(|_| Violation::BadRecords)?;
                    <[u8; 32]>::try_from(digest).map_err(|_| Violation::BadRecords)?;
                }
                let party = self.lent.put(party.as_bytes());
                let items = self.lent.put(items.rest());
                self.intents.push(Intent::Sight {
                    party,
                    catalog,
                    items,
                });
            }
            PlaneOut::Trust {
                check,
                op,
                party,
                item,
            } => {
                let party = self.lent.put(party.as_bytes());
                let item = item.map(|(name, digest)| (self.lent.put(name.as_bytes()), digest));
                self.intents.push(Intent::Trust {
                    check,
                    op,
                    party,
                    item,
                });
            }
            PlaneOut::TrustVerify {
                check,
                party,
                payload,
                signatures,
            } => {
                let lent = &mut self.lent;
                let party = lent.put(party.as_bytes());
                let payload = lent.put(payload);
                let signatures = lent.put(signatures);
                self.intents.push(Intent::TrustVerify {
                    check,
                    party,
                    payload,
                    signatures,
                });
            }
            PlaneOut::Entitle { check, grant } => self.intents.push(Intent::Entitle {
                check,
                grant: self.lent.put(grant.as_bytes()),
            }),
            PlaneOut::Judge {
                check,
                class,
                flags,
                dest,
            } => {
                // §8.6 round 16: allowed in `request` and `piece` answers only; class <= 4 and the two flag
                // bits, else the plane's fault (BadRecords).
                if !matches!(origin, Origin::Request | Origin::Piece(_))
                    || class > EGRESS_CLASS_MAX
                    || flags & !(JUDGE_RESOLVE | JUDGE_REFUSE_PRIVATE) != 0
                {
                    return Err(Violation::BadJudge);
                }
                // BUSBAR-6014: the operator-infrastructure class (2) belongs to a target the operator
                // configured, never to a host a plane names, and it refuses no private address, so a plane's
                // JUDGE in it would be told "allowed" for one. Refused as the plane's fault, before the host is
                // asked. Logged at WARN under the published code each time (the session is cut, so a plane
                // cannot repeat it faster than it can open sessions).
                if class == busbar_contract::conn::codes::EGRESS_OPERATOR_INFRASTRUCTURE {
                    crate::diagnostics::diag_warn!(
                        crate::diagnostics::PLUGIN_CALL_REFUSED_ABI_RULE,
                        "a plane asked JUDGE under the operator-infrastructure egress class; refused"
                    );
                    return Err(Violation::BadJudge);
                }
                self.intents.push(Intent::Judge {
                    check,
                    class,
                    flags,
                    dest: self.lent.put(dest.as_bytes()),
                });
            }
            PlaneOut::Credential {
                check,
                flags,
                argument,
            } => self.intents.push(Intent::Credential {
                check,
                flags,
                argument: self.lent.put(argument),
            }),
            // The loader holds it to `request` and `piece` answers and a 1..=128-byte name; a DATA unit's answer
            // may not state it (it is no read a DATA unit is allowed, below).
            PlaneOut::MemberSetHealth { check, set } => {
                self.intents.push(Intent::MemberSetHealth {
                    check,
                    set: self.lent.put(set.as_bytes()),
                })
            }
            PlaneOut::Lookup { flags, limit, key } => self.intents.push(Intent::Lookup {
                flags,
                limit,
                key: self.lent.put(key),
            }),
            PlaneOut::Store {
                flags,
                ttl_s,
                key,
                value,
            } => {
                let key = self.lent.put(key);
                let value = self.lent.put(value);
                self.intents.push(Intent::Store {
                    flags,
                    ttl_s,
                    key,
                    value,
                });
            }
            PlaneOut::Delete { flags, key } => self.intents.push(Intent::Delete {
                flags,
                key: self.lent.put(key),
            }),
            PlaneOut::Commit { check, ops } => self.intents.push(Intent::Commit {
                check,
                ops: self.lent.put(ops.rest()),
            }),
            PlaneOut::Work {
                check,
                op,
                target,
                reference,
                // INTERFACE-MOVE row 2: the run's lifetime (decoded and bounded by the loader) is the run's
                // ceiling (RUN-ONCE-BILLING D): a WORK_OPEN stating it opens a billed run (RUN-ONCE-WIRE).
                lifetime_s,
            } => {
                let target = target.map(|t| self.lent.put(t.as_bytes()));
                let reference = reference.map(|r| self.lent.put(r.as_bytes()));
                self.intents.push(Intent::Work {
                    check,
                    op,
                    target,
                    reference,
                    lifetime_s,
                });
            }
            PlaneOut::Push { ttl_s, recs } => self.intents.push(Intent::Push {
                ttl_s,
                recs: self.lent.put(recs.rest()),
            }),
            // DATA-PUSH-HELD-TARGET: at most one PUSH_TARGET and one held PUSH per answer, core's own rule for every
            // plane (whatever its adapter checked); a second is the plane's breach.
            PlaneOut::PushTarget {
                check,
                flags,
                ttl_s,
                recs,
            } => {
                if self
                    .intents
                    .iter()
                    .any(|intent| matches!(intent, Intent::PushTarget { .. }))
                {
                    return Err(Violation::BadRecords);
                }
                self.intents.push(Intent::PushTarget {
                    check,
                    flags,
                    ttl_s,
                    recs: self.lent.put(recs.rest()),
                });
            }
            // A held push's ttl is core's (its target's and the queue's), never the plane's.
            PlaneOut::PushHeld { ttl_s: _, recs } => {
                if self
                    .intents
                    .iter()
                    .any(|intent| matches!(intent, Intent::PushHeld { .. }))
                {
                    return Err(Violation::BadRecords);
                }
                self.intents.push(Intent::PushHeld {
                    recs: self.lent.put(recs.rest()),
                });
            }
            PlaneOut::Signal { flags, key } => self.intents.push(Intent::Signal {
                flags,
                key: self.lent.put(key),
            }),
            PlaneOut::Handle(handle) => self.intents.push(Intent::Handle {
                handle: self.lent.put(handle.as_bytes()),
            }),
            PlaneOut::Channel {
                exchange,
                carrier,
                flags,
                framing,
                key,
                head,
            } => {
                self.command_channel = origin == Origin::Channel;
                let key = self.lent.put(key.as_bytes());
                let head = self.lent.put(head.rest());
                self.intents.push(Intent::Channel {
                    exchange,
                    carrier,
                    flags,
                    framing,
                    key,
                    head,
                });
            }
            PlaneOut::ChReady { exchange, tail } => self.intents.push(Intent::ChReady {
                exchange,
                tail: self.lent.put(tail),
            }),
            PlaneOut::WakeAt(mono_ns) => self.wake_at = Some(mono_ns),
            PlaneOut::Detach { ttl_s, flags, key } => {
                self.detach = Some(Detach {
                    ttl_s,
                    flags,
                    key: key.into(),
                });
            }
            _ => self.later = true,
        }
        Ok(())
    }

    /// Closes the answer: the pending head and trailers are flushed.
    pub fn seal(mut self) -> Self {
        self.flush_head();
        self.flush_trailers();
        if let Some(echo) = self.resource_echo.take() {
            if self.exchanges.len() != 1 || self.exchanges[0].id != 0 || self.attempt_fails() {
                self.violation.get_or_insert(Violation::BadRecords);
            } else {
                self.exchanges[0].resource_echo = Some(echo);
            }
        }
        self
    }
}

/// Upstream exchange items come in `upstream`, `piece` and `probe` answers only.
fn upstream_placed(origin: Origin) -> Result<(), Violation> {
    match origin {
        Origin::Upstream | Origin::Piece(_) | Origin::Probe => Ok(()),
        _ => Err(Violation::UpstreamOutOfPlace(origin)),
    }
}

fn fact_val(value: FactRef<'_>) -> FactVal {
    match value {
        FactRef::U(n) => FactVal::U(n),
        FactRef::Text(t) => FactVal::Text(t.into()),
    }
}

/// One plane session under core's hand.
pub struct Task<'k, K: Calls + ?Sized> {
    command_called: bool,
    data: Option<Arc<crate::auth::native_data::NativeDataPending>>,
    declaration: Arc<FrozenUsage>,
    /// A session class that the declaration refuses (an attempt class) has been named by an earlier answer.
    session_class_refused: bool,
    admitted: Option<(
        super::request_admission::AdmittedRequest,
        Arc<super::request_admission::RequestRoutes>,
    )>,
    invocation: Option<crate::host_services::InvocationContext>,
    calls: &'k K,
    /// The plane instance's refused-FORWARD count and window (MC3), a field of the instance's own intents
    /// ([`super::port_intents::IntentHost::walk_refusals`]); `None` for a session run with no such host.
    walk_refusals: Option<&'k WalkRefusals>,
    /// 2A-sec XD-REC259 n1: where the session's resolver records a WORK_OPEN core refused
    /// ([`super::port_intents::Resolver::refused_open`]): a deferred FORWARD stated after it is dropped
    /// ([`Self::piece`]). `None` for a session run with no resolver.
    refused_open: Option<&'k super::port_intents::RefusedOpen>,
    /// R13-RUNBILL: the plane instance's declared fee units (indices in the declaration's classes) and whether the
    /// session is a recovery poll, from its resolver ([`super::port_intents::Resolver::run_fees`]): what an
    /// answer's USAGE rows are routed by ([`super::port_intents::route_run_usage`]). No fee unit and a caller's
    /// session for a session run with no resolver.
    run_fees: (&'k [u32], bool),
    session: Option<K::Session>,
    once: Once,
    usage: SessionUsage,
    /// The session is an upgrade request's (its client side takes messages, [`ClientSink::messages`]): MSG,
    /// UP_MSG on exchange 0 and WAKE_AT are driven by the relay ([`super::port_duplex`]). Set once, by the
    /// attempt feed, before the far end's handshake answer is handed to the plane.
    messages: bool,
    /// Core told the plane why it ends the session (`P_ENDING`): it is told once ([`Task::ending`]).
    told_ending: bool,
    /// MEDIA-ANSWER-FIRST R2: a walk of this session admitted a member and served. Until then the session's
    /// accepted rendezvous exchanges are inert ([`Task::inert`]).
    member_admitted: bool,
    /// The channels this session holds, by exchange; dropping the task detaches them.
    pub(super) held: Channels,
    /// The answers a resolve stage still has to resolve, reused stage to stage (`Task::resolve`).
    pub(super) queue: std::collections::VecDeque<Answer>,
    /// The answers a resolve stage writes, lent to the caller that applies them and handed back emptied
    /// ([`Self::lend_answers`], [`Self::hand_back_answers`]): one buffer reused stage to stage.
    answers: Vec<Answer>,
    /// What the resolver reads from the host for this session's intents (a LOOKUP's hits, a TRUST_STATE's
    /// items, a TRUST_VERIFY's named member), reused intent to intent; empty until the first such intent.
    pub(super) reads: super::port_intents::Reads,
    /// The EMITs of this session's answers held behind their writes, in answer order ([`EmitQueue`]).
    pub(super) emits: EmitQueue,
    /// The request answer's label facts, until the session's [`super::port_serve::Ran`] takes them.
    labels: super::port_serve::Labels,
}

impl<'k, K: Calls + ?Sized> Task<'k, K> {
    /// `request`: the first answer. A refused or failed request has no session (§10.4).
    pub fn begin(
        calls: &'k K,
        req: &PlaneIn<'_>,
        body: &[u8],
        effects: &dyn Effects,
    ) -> Result<(Self, Answer), SessionError> {
        Self::begin_in(calls, req, body, effects, None, None)
    }

    /// Renders an output gate's refusal with the original request body so the plane can identify
    /// the request in its answer. If the plane cannot render it, core supplies its own answer.
    pub fn render_refusal(
        &self,
        req: &PlaneIn<'_>,
        body: &[u8],
        refusal: &crate::refusal::ClientRefusal,
        effects: &dyn Effects,
    ) -> Vec<ToClient> {
        super::port_auth::refuse_request(self.calls, req, body, refusal, effects)
    }

    /// [`Self::begin`], where a USAGE the first answer states and the session refuses is handed to
    /// `books` (`Books::refused`) before the session is dropped: the refused class is audited though
    /// no session outlives the refusal.
    /// `resolver`: the session's resolver: its instance's refused-FORWARD count and window, from its intents, and
    /// where it records a WORK_OPEN core refused.
    pub fn begin_booked(
        calls: &'k K,
        req: &PlaneIn<'_>,
        body: &[u8],
        effects: &dyn Effects,
        books: &dyn super::port_serve::Books,
        resolver: &'k super::port_intents::Resolver<'_>,
    ) -> Result<(Self, Answer), SessionError> {
        Self::begin_in(calls, req, body, effects, Some(books), Some(resolver))
    }

    fn begin_in(
        calls: &'k K,
        req: &PlaneIn<'_>,
        body: &[u8],
        effects: &dyn Effects,
        books: Option<&dyn super::port_serve::Books>,
        resolver: Option<&'k super::port_intents::Resolver<'_>>,
    ) -> Result<(Self, Answer), SessionError> {
        let data = effects.data().cloned();
        if let Some(data) = &data {
            // Each refusal names the check that failed: a static why, never a value of the request.
            let not_driven = |why: &'static str| {
                tracing::warn!(why, "a DATA plane input is not its admitted request");
                SessionError::NotDriven
            };
            if !data.is_live() {
                return Err(not_driven("the admitted request is no longer live"));
            }
            if data.route() != req.route
                || data
                    .selected()
                    .is_some_and(|selected| selected.request().route() != req.route)
            {
                return Err(not_driven("the plane input names another route"));
            }
            if req.request_id != data.binding().invocation().request_id().get() {
                return Err(not_driven("the plane input names another request"));
            }
            // The class the admission handed the plane: a ticket's where a core ticket admitted the
            // request, else a principal's.
            if req.auth != data.auth_class() {
                return Err(not_driven("the plane input is not the admission's class"));
            }
            if req.ticket_record != data.ticket_record() {
                return Err(not_driven("the plane input carries another ticket record"));
            }
            if req.identity != data.identity().identity_records() {
                return Err(not_driven("the plane input carries another identity"));
            }
            // The plane is lent the snapshot's query and fields by the one rule that lends them (`HttpIn::query`,
            // `HttpIn::each_header`): never a client credential field nor a declared carrier, whatever the
            // route's chain read, and never the route's withheld carriers. No credential is ever lent to make
            // the two heads equal.
            let mut admitted = super::port::HttpIn::new(
                super::port::HttpHead::Snapshot(Arc::clone(data.snapshot())),
                bytes::Bytes::new(),
                req.request_id,
            );
            admitted.withhold(Arc::clone(data.withheld()));
            if req.method != data.snapshot().method()
                || req.path != data.snapshot().path()
                || req.query != &*admitted.query()
            {
                return Err(not_driven("the plane input names another method or target"));
            }
            if body != data.snapshot().body() {
                return Err(not_driven("the plane input carries another body"));
            }
            let mut lent = req.headers.iter();
            let mut same = true;
            admitted.each_header(|name, value| {
                same &= lent
                    .next()
                    .is_some_and(|field| field.name.get() == name && field.value.get() == value);
            });
            if !same || lent.next().is_some() {
                return Err(not_driven(
                    "the plane input's header fields are not the admitted request's lent fields",
                ));
            }
            if !effects
                .invocation()
                .is_some_and(|context| context.same_unit(data.context()))
            {
                return Err(not_driven("the plane input runs under another unit"));
            }
            if calls.resource_scoped(req.route) != data.selected().is_some() {
                return Err(not_driven(
                    "the route's resource selection is not the admission's",
                ));
            }
        } else if calls.resource_scoped(req.route) {
            // Factual resource selection alone never grants preparatory plugin dispatch.
            return Err(SessionError::NotDriven);
        }
        let buffered = Buffered::new(effects);
        let origin = effects
            .admission()
            .and_then(|pending| pending.original_route())
            .cloned();
        if origin.as_ref().is_some_and(|origin| {
            !effects
                .invocation()
                .is_some_and(|context| origin.accepts(context, req.route))
        }) {
            return Err(SessionError::NotDriven);
        }
        let declaration = FrozenUsage::of(calls, Some(req.route), origin)?;
        // NEEDS 142 (SECURITY): the session keeps only the plane's declared classes; any other is refused.
        let usage = SessionUsage::declared(Arc::clone(&declaration.classes));
        let invocation = effects.invocation().cloned();
        // What the route says of media sessions, from the mounted generation's port: fixed for the session.
        let mut once = Once {
            media: calls.route_media(req.route),
            media_route: req.route,
            ..Once::default()
        };
        let mut answer = Answer::default();
        // SR5c: lend the plane the admitted body for this call: it may hold it past the call (no copy)
        // through one more reference to the snapshot, given back when the plane drops the hold.
        let lend = data.as_ref().map(|data| {
            busbar_plugin_sdk::host_side::lend::Offer::set(
                Arc::clone(data.snapshot()) as busbar_plugin_sdk::host_side::lend::Owner
            )
        });
        let session = calls
            .request(req, body, &mut |out| {
                answer.take(&out, Origin::Request, &mut once, &buffered);
            })
            .map_err(SessionError::Port)?;
        drop(lend);
        // The request answer's label facts, onto the session's `forward` span.
        super::timing::record_labels(calls.fact_keys(), &answer.facts);
        // The same facts, kept for the unit's records (`port_serve::Ran::labels`).
        let labels = super::port_serve::labels_of(calls.fact_keys(), &answer.facts);
        let mut task = Self {
            command_called: false,
            data,
            declaration,
            session_class_refused: false,
            admitted: None,
            invocation,
            calls,
            walk_refusals: resolver.and_then(|resolver| resolver.walk_refusals()),
            refused_open: resolver.map(|resolver| resolver.refused_open()),
            run_fees: resolver
                .map(|resolver| resolver.run_fees())
                .unwrap_or((&[], false)),
            session: Some(session),
            once,
            usage,
            messages: false,
            told_ending: false,
            member_admitted: false,
            held: Channels::default(),
            queue: std::collections::VecDeque::new(),
            answers: Vec::new(),
            reads: super::port_intents::Reads::default(),
            emits: EmitQueue::default(),
            labels,
        };
        let mut answer = match task.checked(answer) {
            Ok(answer) => answer,
            Err(error) => {
                if let (SessionError::Violation(Violation::Usage(why)), Some(books)) =
                    (&error, books)
                {
                    books.refused(*why, &task.usage);
                }
                // A request answer its route's media rule refused: its `media_session_refused` row.
                if let (Some(row), Some(books)) = (task.take_media_refusal(), books) {
                    books.audit(&row);
                }
                return Err(error);
            }
        };
        buffered.release_for(&mut answer, &mut task.emits);
        Ok((task, answer))
    }

    /// `probe`: opens a health-probe session on one member; its answer is an `upstream` answer (a minimal request
    /// in the target's protocol, or ATT_DECLINE).
    pub fn probe(
        calls: &'k K,
        target: &TargetIn<'_>,
        effects: &dyn Effects,
    ) -> Result<(Self, Answer), SessionError> {
        let buffered = Buffered::new(effects);
        let declaration = FrozenUsage::of(calls, None, None)?;
        let usage = SessionUsage::declared(Arc::clone(&declaration.classes));
        let invocation = effects.invocation().cloned();
        // A probe serves no route, so no declaration opens a media session on it (closed).
        let mut once = Once {
            targeted: true,
            ..Once::default()
        };
        let mut answer = Answer::default();
        let session = calls
            .probe(target, &mut |out| {
                answer.take(&out, Origin::Probe, &mut once, &buffered);
            })
            .map_err(SessionError::Port)?;
        let mut task = Self {
            command_called: false,
            data: None,
            declaration,
            session_class_refused: false,
            admitted: None,
            invocation,
            calls,
            walk_refusals: None,
            refused_open: None,
            run_fees: (&[], false),
            session: Some(session),
            once,
            usage,
            messages: false,
            told_ending: false,
            member_admitted: false,
            held: Channels::default(),
            queue: std::collections::VecDeque::new(),
            answers: Vec::new(),
            reads: super::port_intents::Reads::default(),
            emits: EmitQueue::default(),
            labels: super::port_serve::Labels::new(),
        };
        let mut answer = task.checked(answer)?;
        buffered.release_for(&mut answer, &mut task.emits);
        Ok((task, answer))
    }

    /// The task's answer buffer, lent empty to a caller that resolves into it ([`Self::resolve`]); its
    /// capacity is the one the last stage handed back. A second lend while one is out starts empty.
    pub(crate) fn lend_answers(&mut self) -> Vec<Answer> {
        std::mem::take(&mut self.answers)
    }

    /// A lent answer buffer handed back once its answers are applied: emptied, and kept when it holds
    /// more room than the one the task has, for the next stage to resolve into.
    pub(crate) fn hand_back_answers(&mut self, mut answers: Vec<Answer>) {
        answers.clear();
        if answers.capacity() > self.answers.capacity() {
            self.answers = answers;
        }
    }

    /// The request answer's label facts, taken once by the session's [`super::port_serve::Ran`].
    pub(crate) fn take_labels(&mut self) -> super::port_serve::Labels {
        std::mem::take(&mut self.labels)
    }

    /// The admitted generation remains owned through asynchronous and detached work.
    pub fn invocation(&self) -> Option<&crate::host_services::InvocationContext> {
        self.invocation.as_ref()
    }
    pub(crate) fn data(&self) -> Option<&Arc<crate::auth::native_data::NativeDataPending>> {
        self.data.as_ref()
    }

    /// Test support: the session holds `held` on `exchange`, as the resolver leaves an attached
    /// CHANNEL or an accepted rendezvous's bridge (`port_intents`), for a test outside this module.
    #[cfg(test)]
    pub(crate) fn hold_for_test(
        &mut self,
        exchange: u32,
        held: Box<dyn super::port_channels::Held>,
    ) {
        self.held.insert(exchange, held);
    }

    pub(crate) fn is_command(&self) -> bool {
        self.admitted
            .as_ref()
            .is_some_and(|(request, _)| request.registered_command().is_some())
    }

    /// The selected command callback runs once, after the same request's admission and hooks.
    /// Attempt zero is reserved for this callback: it is not an HTTP preparation ordinal.
    /// A command has no prepared selected send, so it is the ordinary cohort's: a native DATA unit
    /// drives it only when the unit carries no resource selection (its money is the ordinary unit
    /// its pending admission committed), the same rule as the ordinary walk
    /// ([`super::port_upstream::attempts_driven`]).
    pub(crate) fn command(
        &mut self,
        wants: &super::port_upstream::Wants,
        protocol: &str,
        effects: &dyn Effects,
    ) -> Result<Answer, SessionError> {
        let (request, routes) = self.admitted.as_ref().ok_or(SessionError::NotDriven)?;
        let data = self.data.as_ref().map(|data| data.selected().is_some());
        if self.command_called
            || !request.is_live()
            || !self
                .invocation
                .as_ref()
                .is_some_and(|context| context.same_unit(request.context()))
            || !request.accepts_forward(routes, wants.member.as_deref(), wants.upstream.as_deref())
            || !super::port_upstream::attempts_driven(data)
        {
            return Err(SessionError::NotDriven);
        }
        let definition = request
            .registered_command()
            .cloned()
            .ok_or(SessionError::NotDriven)?;
        self.command_called = true;
        let target = TargetIn {
            attempt: 0,
            flags: 0,
            protocol,
            member: "",
            base_path: "",
            upstream: &definition.name,
            provider: "{}",
            params: &[],
            admission: &[],
        };
        let buffered = Buffered::new(effects);
        let mut answer = Answer::default();
        let session = self.session.as_mut().ok_or(SessionError::Over)?;
        let once = &mut self.once;
        let called = self.calls.channel(session, &target, &mut |out| {
            answer.take(&out, Origin::Channel, once, &buffered);
        });
        if answer.intents.len() != 1 {
            answer.violation.get_or_insert(Violation::BadRecords);
        }
        let mut answer = self.settle(called, answer)?;
        buffered.release_for(&mut answer, &mut self.emits);
        Ok(answer)
    }

    /// OUTPUT-GATE: an output gate refused a held window whose client END core then dropped with it,
    /// so the client never had that END. The plane renders the refusal in-stream and ends the
    /// response itself; its END is the response's only one.
    pub(crate) fn end_withheld(&mut self) {
        self.once.ended = false;
    }

    /// Answer first: the session's FORWARD came after its client response was complete (a media session's
    /// deferred FORWARD, `Once::forward`). Its walk can write the client nothing more: a walk that fails ends
    /// the session in-session, with no second client response.
    #[must_use]
    pub(crate) fn answered_first(&self) -> bool {
        self.once.answered_first
    }

    /// The session's client response has been ended (its END handed to core).
    #[must_use]
    pub(crate) fn response_ended(&self) -> bool {
        self.once.ended
    }

    /// The session stated its FORWARD (in its request answer, deferred, or after its response).
    #[must_use]
    pub(crate) fn forwarded(&self) -> bool {
        self.once.forwarded
    }

    /// MEDIA-ANSWER-FIRST on a pending admission (INTERFACE-MOVE row 25): the walk a session that accepted an offer
    /// (RV_ACCEPT) and has not forwarded is admitted on, with its request: the W_* wants its accept stated, read
    /// once ([`Self::accept_walk`]); an accept that named no member, the route's unnamed walk. `None`: the session
    /// accepted no offer.
    #[must_use]
    pub(crate) fn answers_first_walk(&self) -> Option<super::port_upstream::Wants> {
        (!self.once.media_accepted.is_empty())
            .then(|| self.once.accept_walk.clone().unwrap_or_default())
    }

    /// The walk `answer` states beside its RV_ACCEPT (W_* wants with no FORWARD; a raised need rides an ATTEMPT
    /// instead), kept as the session's one statement of it. The plugin loader proved the answer's own grammar (one
    /// accept, each want once, its shape, the bound on needs and on a sticky key) and core takes those wants as
    /// proved; what needs the session's state is judged here: the session's first accept (`accepted_before`: its
    /// accepts before this answer), before the unit's admission and before any FORWARD. The walk is kept for the
    /// admission and the deferred FORWARD. `Err`: the static why of the plane's fault.
    fn accept_walk(&mut self, answer: &Answer, accepted_before: usize) -> Result<(), &'static str> {
        let accepts = answer.intents.iter().any(|intent| {
            matches!(intent, Intent::Rendezvous { flags, .. }
                    if *flags == busbar_plugin_sdk::plane::RV_ACCEPT)
        });
        if !accepts
            || answer.forward.is_some()
            || !answer
                .facts
                .iter()
                .any(|(key, _)| busbar_ports::plane::wants::is_want(*key))
        {
            return Ok(());
        }
        // MC5: an accept's walk never stands beside an ATTEMPT (the adapter places an accept in `request` and
        // `piece(FROM_CORE)` answers and an ATTEMPT in the others; a double that brings both is the plane's fault).
        if answer.attempt.is_some() {
            return Err("the accept's walk stands beside an ATTEMPT");
        }
        if accepted_before != 0 || self.once.accept_walk.is_some() {
            return Err("a later accept states the session's walk again");
        }
        if self.admitted.is_some() || self.once.forwarded {
            return Err("the walk is stated after the session's admission or its FORWARD");
        }
        self.once.accept_walk = Some(super::port_upstream::Wants::from_facts(&answer.facts));
        Ok(())
    }

    /// The session holds an accepted rendezvous exchange that is still open: an exchange it accepted an offer
    /// on (`Once::media`) whose bridge is still held.
    #[must_use]
    pub(crate) fn holds_accepted(&self) -> bool {
        self.once.media_accepted.iter().any(|accepted| {
            self.held
                .get(accepted)
                .is_some_and(|held| super::port_channels::Held::rendezvous(&**held))
        })
    }

    /// MEDIA-ANSWER-FIRST R2, the inert window: from its accept until a walk of the session admitted a member,
    /// an accepted rendezvous exchange carries nothing between the caller and the plane but core-written stream
    /// heads. `true` for such an exchange while no member is admitted.
    #[must_use]
    pub(crate) fn inert(&self, exchange: u32) -> bool {
        !self.member_admitted && self.once.media_accepted.contains(&exchange)
    }

    /// A walk of this session admitted a member and served: the inert window is over ([`Self::inert`]).
    pub(crate) fn admit_member(&mut self) {
        self.member_admitted = true;
    }

    /// MEDIA-ANSWER-FIRST R3/R5: core ends this session itself after its client response was complete (no
    /// FORWARD within the window, or a walk that served no member). A plane that stated D_ENDING is handed
    /// `piece(FROM_CORE, 0, P_ENDING, EndingRec{reason})` once; its answer may carry FACT*, USAGE*, METRIC*,
    /// AUDIT* only. A to-client record is FAULT ([`Violation::AfterEnd`], the response being complete), as is
    /// an intent, an upstream record, an EX_MSG, a FORWARD, a wake time or a DETACH
    /// ([`Violation::BadRecords`]). `Ok(None)`: the plane states no D_ENDING, or was told already.
    ///
    /// # Errors
    /// The plane refused, failed or faulted answering, or answered more than its accounting.
    pub(crate) fn ending_after_answer(
        &mut self,
        reason: u32,
        effects: &dyn Effects,
    ) -> Result<Option<Answer>, SessionError> {
        if !self.calls.ending() || std::mem::replace(&mut self.told_ending, true) {
            return Ok(None);
        }
        let mut rec = [0u8; std::mem::size_of::<busbar_plugin_sdk::plane::EndingRec>()];
        rec[..4].copy_from_slice(&reason.to_le_bytes());
        let answer = self.piece(
            FROM_CORE,
            0,
            busbar_plugin_sdk::plane::P_ENDING,
            &rec,
            effects,
        )?;
        let accounting_only = answer.client.is_empty()
            && answer.head.is_none()
            && answer.forward.is_none()
            && answer.exchanges.is_empty()
            && answer.ex_msgs.is_empty()
            && answer.intents.is_empty()
            && answer.wake_at.is_none()
            && answer.detach.is_none();
        if !accounting_only {
            self.session = None;
            return Err(SessionError::Violation(Violation::BadRecords));
        }
        Ok(Some(answer))
    }

    pub(crate) fn bind_admission(
        &mut self,
        pending: &super::port_admission::Pending,
    ) -> Result<(), SessionError> {
        let admitted = pending.admitted().ok_or(SessionError::NotDriven)?;
        if let Some(data) = &self.data {
            let execution = data.execution().ok_or(SessionError::NotDriven)?;
            if !execution.context().same_unit(admitted.request.context())
                || execution.binding().check_executing().is_err()
                || !data.is_live()
            {
                return Err(SessionError::NotDriven);
            }
        }
        if self.admitted.is_some()
            || !self
                .invocation
                .as_ref()
                .is_some_and(|context| context.same_unit(admitted.request.context()))
        {
            return Err(SessionError::NotDriven);
        }
        pending.accept_admission()?;
        self.admitted = Some((admitted.request.clone(), pending.routes()));
        Ok(())
    }

    /// Whether this session's plane stated D_ENDING: core tells it why it ends a held unit (`P_ENDING`),
    /// and then calls nothing else on the session but its end.
    #[must_use]
    pub fn told_why_it_ends(&self) -> bool {
        self.calls.ending()
    }

    /// Core ends this live session itself, for `reason` (END_*): a plane that stated D_ENDING is handed
    /// `piece(FROM_CORE, 0, P_ENDING, EndingRec)` once, and its answer (its last to-client records, in the
    /// client's protocol) is returned for the driver to write before the end. `None`: the plane states no
    /// D_ENDING, refused or failed the piece, or answered a record a last answer may not carry (an upstream
    /// record, an intent, a FORWARD), or was told already (the piece is sent at most once per session): the
    /// unit ends the same way, with no last message.
    pub fn ending(&mut self, reason: u32, effects: &dyn Effects) -> Option<Answer> {
        self.ending_with_drain(reason, std::time::Duration::ZERO, effects)
    }

    /// End with the actual remaining drain window. Non-drain reasons always carry zero.
    pub fn ending_with_drain(
        &mut self,
        reason: u32,
        remaining: std::time::Duration,
        effects: &dyn Effects,
    ) -> Option<Answer> {
        if !self.calls.ending() || std::mem::replace(&mut self.told_ending, true) {
            return None;
        }
        // EndingRec, little-endian: the unchanged reason/reserved prefix, then the drain window.
        let mut rec = [0u8; std::mem::size_of::<busbar_plugin_sdk::plane::EndingRec>()];
        rec[..4].copy_from_slice(&reason.to_le_bytes());
        if reason == busbar_plugin_sdk::plane::END_DRAINING {
            let millis = u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX);
            rec[8..16].copy_from_slice(&millis.to_le_bytes());
        }
        let answer = self
            .piece(
                FROM_CORE,
                0,
                busbar_plugin_sdk::plane::P_ENDING,
                &rec,
                effects,
            )
            .ok()?;
        let last_only = answer.forward.is_none()
            && answer.exchanges.is_empty()
            && answer.ex_msgs.is_empty()
            && answer.intents.is_empty();
        last_only.then_some(answer)
    }

    /// One `piece`.
    pub fn piece(
        &mut self,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        effects: &dyn Effects,
    ) -> Result<Answer, SessionError> {
        let buffered = Buffered::new(effects);
        let origin = Origin::Piece(from);
        let calls = self.calls;
        // What the piece says of the walk is known before the plane answers it: an issue in the
        // answer to the far end's END is judged on that END. A media leg held on exchange 0 (the
        // datagram leg the attempt dialled, §12.13) is no far-end reply: its stream heads and
        // ends never say what the walk answered.
        let leg_zero = exchange == 0
            && self
                .held
                .get(&0)
                .is_some_and(|held| super::port_channels::Held::rendezvous(&**held));
        if !leg_zero {
            self.once.walk_piece(from, exchange, flags, bytes);
        }
        // Answer first: whether the session holds an accepted rendezvous exchange now, as the plane answers.
        self.once.bridge_held = self.holds_accepted();
        let once = &mut self.once;
        let session = self.session.as_mut().ok_or(SessionError::Over)?;
        let mut answer = Answer::for_exchange(exchange);
        let called = calls.piece(session, from, exchange, flags, bytes, &mut |out| {
            answer.take(&out, origin, once, &buffered);
        });
        if answer.forward.is_some() {
            if !forward_carries(&answer.intents, self.once.responded) {
                answer
                    .violation
                    .get_or_insert(Violation::ForwardBesideIntent);
            } else if let Some(open) = self.refused_open {
                // 2A-sec XD-REC259 n1, n1b: a deferred FORWARD after a WORK_OPEN core refused is still that work's
                // FORWARD: dropped and recorded as dropped, it ends unwalked on the work's refusal, as one beside it
                // (`Resolver::works`).
                open.drop_on(&mut answer.forward);
            }
        }
        let mut answer = self.settle(called, answer)?;
        buffered.release_for(&mut answer, &mut self.emits);
        Ok(answer)
    }

    /// The top-level keys a hook's REWRITE may carry for this task's plane (D_REWRITE_KEY), decided at load.
    pub fn rewrite_keys(&self) -> &'k [Box<str>] {
        let calls: &'k K = self.calls;
        calls.rewrite_keys()
    }

    /// `rewrite` (a hook's REWRITE).
    pub fn rewrite(
        &mut self,
        conversation: &[u8],
        effects: &dyn Effects,
    ) -> Result<Answer, SessionError> {
        let buffered = Buffered::new(effects);
        let calls = self.calls;
        let once = &mut self.once;
        let session = self.session.as_mut().ok_or(SessionError::Over)?;
        let mut answer = Answer::default();
        let called = calls.rewrite(session, conversation, &mut |out| {
            answer.take(&out, Origin::Rewrite, once, &buffered);
        });
        // IF §8.6: a rewrite that does not fit leaves the original request usable.
        // This exception belongs only to rewrite; other failed operations cancel the session.
        if let Err(
            error @ PortError::Refused {
                code: busbar_plugin_sdk::fail::refused::R_INVALID,
                ..
            },
        ) = called
        {
            return Err(SessionError::Port(error));
        }
        let mut answer = self.settle(called, answer)?;
        buffered.release_for(&mut answer, &mut self.emits);
        Ok(answer)
    }

    /// `end`: consumes the session. A task whose session is already gone answers `Over`.
    pub fn end(&mut self, effects: &dyn Effects) -> Result<Answer, SessionError> {
        let buffered = Buffered::new(effects);
        let session = self.session.take().ok_or(SessionError::Over)?;
        let mut answer = Answer::default();
        let once = &mut self.once;
        self.calls
            .end(session, &mut |out| {
                answer.take(&out, Origin::End, once, &buffered);
            })
            .map_err(SessionError::Port)?;
        let mut answer = self.checked(answer)?;
        buffered.release_for(&mut answer, &mut self.emits);
        Ok(answer.seal())
    }

    /// `upstream`: one attempt's encoding, or its ATT_DECLINE.
    pub fn upstream(
        &mut self,
        target: &TargetIn<'_>,
        effects: &dyn Effects,
    ) -> Result<Answer, SessionError> {
        let expected = match expected_resource_echo(target.admission) {
            Ok(expected) => expected,
            Err(()) => {
                self.session = None;
                return Err(SessionError::Violation(Violation::BadRecords));
            }
        };
        let buffered = Buffered::new(effects);
        let calls = self.calls;
        let once = &mut self.once;
        let session = self.session.as_mut().ok_or(SessionError::Over)?;
        let mut answer = Answer::default();
        let called = calls.upstream(session, target, &mut |out| {
            answer.take(&out, Origin::Upstream, once, &buffered);
        });
        let declined = answer
            .attempt
            .as_ref()
            .is_some_and(|a| a.verdict == ATT_DECLINE);
        if let Err(violation) =
            answer
                .preparation
                .validate(self.declaration.declaration(), target, declined)
        {
            answer.violation.get_or_insert(violation);
        }
        if !declined && answer.resource_echo.as_ref().map(ResourceEcho::borrowed) != expected {
            answer.violation.get_or_insert(Violation::BadRecords);
        }
        let mut answer = self.settle(called, answer)?;
        buffered.release_for(&mut answer, &mut self.emits);
        Ok(answer)
    }

    /// The last USAGE per (class, source) any answer of this session stated (IF §12.4).
    pub fn usage(&self) -> &SessionUsage {
        &self.usage
    }

    /// The `media_session_refused` row of the media refusal that dropped this session ([`Once::media`]), once:
    /// its route and core's static why, for the session's books (the audit chain its media rows all go to).
    pub(crate) fn take_media_refusal(&mut self) -> Option<AuditRow> {
        let why = self.once.media_refused.take()?;
        Some(AuditRow {
            verdict: AUDIT_REJECTED,
            action: crate::media::unit::MEDIA_SESSION_REFUSED.into(),
            resource: crate::media::unit::refused_resource(self.once.media_route, why).into(),
        })
    }

    /// The session ceiling the plane states (D_SESSION_CEILING_S), in whole seconds; `0` = none.
    pub(super) fn session_ceiling_secs(&self) -> u64 {
        self.calls.session_ceiling_secs()
    }

    /// Whether the session is still open.
    pub fn open(&self) -> bool {
        self.session.is_some()
    }

    /// This session is an upgrade request's: from here on its answers may carry messages (see the field).
    pub(crate) fn message_session(&mut self) {
        self.messages = true;
    }

    /// Whether [`Self::message_session`] was called.
    pub(crate) fn carries_messages(&self) -> bool {
        self.messages
    }

    fn settle(
        &mut self,
        called: Result<(), PortError>,
        answer: Answer,
    ) -> Result<Answer, SessionError> {
        if let Err(e) = called {
            self.session = None;
            return Err(SessionError::Port(e));
        }
        self.checked(answer)
    }

    /// STREAMS-P3 s2.9: the F_TRANSLATION_FROM/F_TRANSLATION_TO pair any answer of the session may state. It counts
    /// once per session on `busbar_translations_total`, labelled with the plane's own D_PROVIDER_PROTOCOL words
    /// (never the answer's text), and only when the two differ. One without the other, or a word the plane did
    /// not declare, is the plane's breach.
    fn translation(&mut self, answer: &Answer) -> Result<(), SessionError> {
        let stated = |key: u32| {
            answer
                .facts
                .iter()
                .find(|(held, _)| *held == key)
                .map(|(_, value)| value)
        };
        let (from, to) = match (stated(F_TRANSLATION_FROM), stated(F_TRANSLATION_TO)) {
            (None, None) => return Ok(()),
            (Some(from), Some(to)) => (from, to),
            _ => return Err(SessionError::Violation(Violation::BadRecords)),
        };
        let calls = self.calls;
        let protocols = calls.protocols();
        let declared = |value: &FactVal| match value {
            FactVal::Text(word) => protocols.iter().find(|held| **held == *word),
            FactVal::U(_) => None,
        };
        let (Some(from), Some(to)) = (declared(from), declared(to)) else {
            return Err(SessionError::Violation(Violation::BadRecords));
        };
        if from != to && !self.once.translated {
            self.once.translated = true;
            crate::telemetry::translation(from, to);
        }
        Ok(())
    }

    /// A violation drops the session, which cancels it; the plane is told nothing.
    fn checked(&mut self, answer: Answer) -> Result<Answer, SessionError> {
        let mut answer = answer.seal();
        // Each refusal names the check that failed: a static why, never a value of the answer.
        let not_driven = |why: &'static str| {
            tracing::warn!(why, "a DATA unit's plane answer is not one it drives");
            SessionError::NotDriven
        };
        if self.data.as_ref().is_some_and(|data| !data.is_live()) {
            self.session = None;
            return Err(not_driven("the admitted request is no longer live"));
        }
        // Media sessions are declared: every session's RENDEZVOUS and datagram legs meet its route's media
        // rule, DATA or not ([`Once::media`]). A refusal drops the session and is audited with a static why.
        let accepted_before = self.once.media_accepted.len();
        if let Err(why) = self.once.media(&answer.intents, &answer.exchanges) {
            self.session = None;
            tracing::warn!(why, "a session's rendezvous is not one its route declares");
            // Its `media_session_refused` row goes on the session's books (`take_media_refusal`).
            self.once.media_refused = Some(why);
            return Err(SessionError::NotDriven);
        }
        // MEDIA-ANSWER-FIRST (INTERFACE-MOVE row 25): the walk an accept states beside it is the session's one
        // statement of it ([`Self::accept_walk`]); anything else is the plane's fault, never resolved to part of it.
        if let Err(why) = self.accept_walk(&answer, accepted_before) {
            self.session = None;
            tracing::warn!(
                audit = "accept_walk_refused",
                why,
                "a session's accept states its walk out of place: the plane is faulted"
            );
            return Err(SessionError::Violation(Violation::AcceptWalk));
        }
        // A message session (an upgrade request's, `Self::message_session`) carries MSG, UP_MSG on exchange 0
        // and WAKE_AT: the relay drives exactly those. Everything else a DATA unit does not drive stays
        // refused for it too.
        let messages = self.messages;
        if self.data.is_some() {
            // A DATA unit with no resource selection drives channels as it drives its selected
            // command (`Self::command`), by the ordinary cohort's one rule
            // (`port_upstream::attempts_driven`): core attaches a CHANNEL to the session's own
            // upstream, never one the plane names (`port_channels::UpstreamHost`), under the unit's
            // channel budget; CH_READY reaches only a channel the session holds; an EX_MSG is
            // carried only to a channel the session holds (`port_carrier::write_channels`). An
            // EX_MSG to an exchange that holds no channel, or holds a rendezvous, stays refused.
            let channels = super::port_upstream::attempts_driven(
                self.data.as_ref().map(|data| data.selected().is_some()),
            );
            let held = &self.held;
            // A run's durable work and final usage (WORK, RUN_USAGE) is the caller's own only on a
            // route whose record keeps state per caller (CALLERS_DISTINCT,
            // `NativeDataPending::owns_records`) and only for a verified subject: the anonymous
            // caller's scope is a session handle, shared by whoever presents it. The resolver binds
            // each to the verified principal and refuses it without one (`port_intents`'s `works`
            // and `run_caller`); the pending screen holds it until admission. Anywhere else it
            // stays refused below.
            let custody = self.data.as_ref().is_some_and(|data| {
                data.owns_records()
                    && data.identity().subject() != crate::auth::native_chain::ANONYMOUS
            });
            let refused = if answer.emitted {
                Some("the answer EMITs to a carrier")
            } else if answer.ex_msgs.iter().any(|message| {
                !channels
                    || !held
                        .get(&message.exchange)
                        .is_some_and(|channel| !channel.rendezvous())
            }) {
                Some("the answer writes messages to another exchange")
            // DETACH and WAKE_AT are driven for a DATA unit: a held stream (a legacy
            // HTTP+SSE GET) outlives its response under the unit's own admitted generation, is
            // registered under the verified subject (`PortCarrier::register`), and is woken by the
            // carrier's pump; the admission lease stays owned through it (`Self::invocation`).
            } else if !messages
                && answer
                    .client
                    .iter()
                    .any(|item| matches!(item, ToClient::Msg { .. }))
            {
                Some("the answer writes a message to the caller")
            } else if answer
                .exchanges
                .iter()
                .any(|exchange| !exchange.msgs.is_empty() && (!messages || exchange.id != 0))
            {
                // An exchange beyond exchange 0 (UP_NEW) is driven by the attempt walk: it is sent once the
                // reply in hand has ended (`port_upstream::run_attempts`).
                Some("the answer writes messages to an exchange")
            // The reads (LOOKUP, ENTITLE, JUDGE, and the destination's verification: TRUST,
            // TRUST_VERIFY), the handle that scopes an anonymous caller (HANDLE), and record writes
            // (STORE, DELETE, COMMIT) whose own flags bind every record to the caller
            // (`caller_scoped_write`), and the sighting of the destination a call verifies (SIGHT:
            // the list the plane fetched from its own configured upstream before the TRUST read of
            // the called item; it records what was seen in the plane's own trust book and can only
            // hold or quarantine, never approve): any other write is refused here, whatever the
            // plane asked. A write is resolved only after the unit is admitted: the pending
            // admission's screen holds it (`port_serve`; a SIGHT is an opaque write, so a TRUST read
            // beside it waits for it), and the resolver scopes a record write to the DATA
            // identity's subject, or the anonymous caller's handle (`port::serve_inner`'s principal).
            } else if let Some(intent) = answer.intents.iter().find(|intent| {
                !matches!(
                    intent,
                    Intent::Lookup { .. }
                        | Intent::Entitle { .. }
                        | Intent::Judge { .. }
                        | Intent::Handle { .. }
                        | Intent::Sight { .. }
                        | Intent::Credential { .. }
                        // I_ISSUE_FOR_RESOURCE: only on the narrow rule of `Once::data_issue`
                        // below (once, for its own verified seat, after a 2xx walk), then judged
                        // by core itself (`port_intents::issues`); a unit whose route dials a far
                        // end before it issues is a DATA unit.
                        | Intent::Issue { .. }
                        // Already judged by `Once::media` above.
                        | Intent::Rendezvous { .. }
                        // DATA-PUSH-HELD-TARGET: the held push names a target a verified caller set (its
                        // reference and task) and nothing else; core resolves it in memory. The SET is
                        // driven for a verified principal only: the anonymous caller's is refused below
                        // before it is resolved. A push with its own address is refused below.
                        | Intent::PushHeld { .. }
                        | Intent::PushTarget { .. }
                ) && !(channels
                    && matches!(intent, Intent::Channel { .. } | Intent::ChReady { .. }))
                    && !(custody && matches!(intent, Intent::Work { .. } | Intent::RunUsage { .. }))
                    && !super::port_intents::verifies_destination(intent)
                    && super::port_intents::caller_scoped_write(intent, &answer.lent) != Some(true)
            }) {
                // The intent's own shape (its op and flags; its key and value stay in the lent bytes).
                tracing::warn!(?intent, "a DATA unit's plane answer states this intent");
                if matches!(intent, Intent::Push { .. }) {
                    // A push that states its own address, method or headers is a verified caller's only.
                    crate::diagnostics::diag_warn!(
                        crate::diagnostics::PUSH_URL_ON_DATA_UNIT,
                        "a DATA unit's plane stated a push with its own address: refused"
                    );
                    Some("the answer states a push with its own address")
                } else {
                    Some("the answer states an intent a DATA unit does not drive")
                }
            } else {
                None
            };
            if let Some(why) = refused {
                self.session = None;
                return Err(not_driven(why));
            }
            // An issue outside the DATA unit's narrow rule is core's not-trusted refusal (403),
            // audited and counted; the session is dropped, so nothing it staged is applied.
            if let Some(data) = self.data.as_ref() {
                let caller = IssueCaller {
                    own_seat: data.issues_as_itself(),
                    messages,
                    principal: data.identity().subject(),
                };
                if !self.once.data_issue(&answer, &caller, &super::CoreAudit) {
                    self.session = None;
                    tracing::warn!(
                        audit = "credential_not_trusted",
                        route = data.route(),
                        "a DATA unit's issue was refused: outside its rule"
                    );
                    return Err(SessionError::CoreRefused(
                        busbar_plugin_sdk::fail::refused::R_NOT_TRUSTED,
                    ));
                }
            }
            // An append to the caller's own chain is driven for a verified subject only: the
            // anonymous caller's scope is a session handle, shared by whoever presents it.
            let verified = self.data.as_ref().is_some_and(|data| {
                data.identity().subject() != crate::auth::native_chain::ANONYMOUS
            });
            if !verified
                && answer
                    .intents
                    .iter()
                    .any(super::port_intents::caller_chain_append)
            {
                self.session = None;
                tracing::warn!(
                    audit = "caller_chain_unverified",
                    "a DATA unit's caller chain append was refused: the caller has no verified subject"
                );
                return Err(SessionError::UnverifiedCallerChain);
            }
            // DATA-PUSH-HELD-TARGET (designer 2A B3): a DATA unit's SET requires a verified principal. The
            // anonymous caller's PUSH_TARGET ends the session here, before anything is resolved: no standing
            // read, no address resolution, nothing held.
            if !verified
                && answer
                    .intents
                    .iter()
                    .any(|intent| matches!(intent, Intent::PushTarget { .. }))
            {
                self.session = None;
                // Designer 2A L3: counted, and reported once a window (`plane_push_held_refused`).
                crate::push::held::anonymous_set_refused();
                return Err(not_driven(
                    "the anonymous caller's answer sets a push target",
                ));
            }
        }
        // A FORWARD walks what its unit was admitted on, and an answer-first session's FORWARD restates the walk its
        // accept stated (INTERFACE-MOVE row 25): never a second admission. Refused loudly, with the route, the walks
        // admitted and accepted and the one stated (operator names only, never a credential).
        if let Some(forward) = &answer.forward {
            let wants = forward.walk();
            let admitted = self.admitted.as_ref().filter(|(admitted, routes)| {
                !admitted.accepts_forward(
                    routes,
                    wants.member.as_deref(),
                    wants.upstream.as_deref(),
                )
            });
            let accepted = self.once.accept_walk.as_ref();
            // The SAME walk, every want equal (MC2): the grant and the money were judged on the accept's walk alone, so a
            // member, a need, a sticky key, a stream or a sight stated now is a walk nobody judged.
            let restated = accepted.is_none_or(|accepted| accepted == wants);
            if admitted.is_some() || !restated {
                // Counted on the plane instance, and one line per instance per window (MC3): the plane writes the
                // member texts, so they are held to a bound and escaped.
                // The count lives on the instance's intents (`IntentHost::walk_refusals`, a field of what the kernel built
                // for it at config apply); a session run with none names no window and logs each.
                // Every refusal is counted where an operator reads it, the held ones included (MCb).
                metrics::counter!(crate::snapshot::PLANE_FORWARD_WALK_REFUSED_TOTAL).increment(1);
                let due = match self.walk_refusals {
                    Some(refusals) => refusals.refused(crate::store::now_ms()),
                    None => Some(0),
                };
                if let Some(repeats) = due {
                    tracing::warn!(
                        audit = "forward_walk_refused",
                        route = self.once.media_route,
                        admitted = ?admitted.map(|(admitted, _)| admitted.member_set()),
                        accepted = ?accepted.and_then(|accepted| accepted.walk_selector()).map(bounded),
                        stated = ?wants.walk_selector().map(bounded),
                        refused = self.walk_refusals.map_or(0, WalkRefusals::count),
                        repeats,
                        "a FORWARD names another walk than the one its unit was admitted on: the session is refused (one line per plane instance per window)"
                    );
                }
                self.session = None;
                return Err(SessionError::NotDriven);
            }
        }
        if let Some(v) = answer.violation {
            self.session = None;
            return Err(SessionError::Violation(v));
        }
        self.translation(&answer)
            .inspect_err(|_| self.session = None)?;
        // An open request body (UP_OPEN) rides only a message session's exchange 0 whose far-end carrier has no
        // messages: the caller's messages become the body's bytes. Anywhere else it is a broken answer.
        if answer.exchanges.iter().any(|exchange| {
            exchange.open
                && (!messages
                    || exchange.carrier == busbar_ports::plane::core_carrier::FRAMED_DUPLEX)
        }) {
            self.session = None;
            return Err(SessionError::Violation(Violation::BadRecords));
        }
        let validate = |class: &str| {
            self.declaration
                .declaration()
                .validate_session_class(class)
                .is_err()
        };
        let session_class_refused =
            self.session_class_refused || answer.usage.iter().any(|usage| validate(&usage.class));
        if self.once.forwarded && session_class_refused {
            self.session = None;
            return Err(SessionError::Violation(Violation::BadRecords));
        }
        // RUN-ONCE: the USAGE rows of an answer that states RUN_USAGE are its run's final usage (the
        // creator's, by the run's binding), never this unit's: judged as every USAGE first (class, scale,
        // source), then moved onto the RUN_USAGE intent, so the session's usage below keeps none of them.
        // R13-RUNBILL: but the rows of the plane's declared fee-unit classes are this request's fee report
        // and stay on it; a recovery poll (no caller) states none. Routed on every answer.
        if answer
            .intents
            .iter()
            .any(|intent| matches!(intent, Intent::RunUsage { .. }))
        {
            self.validated_usage(&answer)
                .inspect_err(|_| self.session = None)?;
        }
        let (fee_units, recovery) = self.run_fees;
        let fees = super::port_intents::RunFees {
            classes: &self.declaration.classes,
            fee_units,
            recovery,
        };
        super::port_intents::route_run_usage(&mut answer, fees).map_err(|violation| {
            self.session = None;
            SessionError::Violation(violation)
        })?;
        let usage = self
            .validated_usage(&answer)
            .inspect_err(|_| self.session = None)?;
        // An attempt's usage belongs to an admitted attempt, and no walk admits one: it is a broken answer.
        if answer.attempt_usage || answer.attempt_end.is_some() {
            self.session = None;
            return Err(SessionError::Violation(Violation::BadRecords));
        }
        self.usage = usage;
        // Row 11: the plane's USAGE_UNREAD rides the session's usage, the one set every end hands
        // its books: the money marks the unit unread from it (`PortMoney::ended_taken`).
        if let Some(reason) = answer.usage_unread {
            self.usage.state_unread(reason);
        }
        self.session_class_refused = session_class_refused;
        // MEDIA-OWNED: an answer that ends the client response of a session
        // that holds an accepted media session and has not forwarded (MEDIA-ANSWER-FIRST: its walk
        // follows the answer) hands the call's life to that media session: from here neither the
        // caller's connection's end nor the request's deadline cuts it; a cancel (revocation,
        // drain, reset), a dried budget and the held session's own bounds still do. Marked here,
        // before the END is handed to the caller's side, so no caller can read the answer first.
        if self.once.ended && !self.once.forwarded && self.holds_accepted() {
            if let Some(data) = self.data.as_ref() {
                data.media_owns();
            }
        }
        Ok(answer.seal())
    }

    /// The session's usage with this answer's USAGE kept, or the first refusal. A class the plane did
    /// not declare is noted on the session's own usage (NEEDS 142), so its `Failed` end audits it once
    /// (`usage_class_undeclared`); nothing of the refused answer is kept.
    fn validated_usage(&mut self, answer: &Answer) -> Result<SessionUsage, SessionError> {
        let mut usage = self.usage.clone();
        for u in &answer.usage {
            let rec = UsageRec {
                amount: u.amount,
                scale: u.scale,
                source: u.source,
            };
            if let Err(why) = usage.answer(&u.class, rec) {
                if why == UsageInvalid::Class {
                    self.usage.refuse_undeclared(&u.class);
                }
                return Err(SessionError::Violation(Violation::Usage(why)));
            }
        }
        Ok(usage)
    }
}

/// What a local-answer session produced for the client.
#[derive(Debug)]
pub struct Local {
    pub client: Vec<ToClient>,
    /// The AUDIT rows of both answers, in order.
    pub audits: Vec<AuditRow>,
    /// The last USAGE per (class, source) the session stated.
    pub usage: SessionUsage,
}

/// A session the plane answers locally: `request`, then `end`. A FORWARD, or an item a later slice drives, is
/// `NotDriven` here (the session is cancelled by the drop).
pub fn run_local<K: Calls + ?Sized>(
    calls: &K,
    req: &PlaneIn<'_>,
    body: &[u8],
    effects: &dyn Effects,
) -> Result<Local, SessionError> {
    let (mut task, first) = Task::begin(calls, req, body, effects)?;
    if first.forward.is_some() || first.later || !first.intents.is_empty() {
        return Err(SessionError::NotDriven);
    }
    let mut client = first.client;
    let mut audits = first.audits;
    let last = task.end(effects)?;
    if last.forward.is_some() || last.later || !last.intents.is_empty() {
        return Err(SessionError::NotDriven);
    }
    client.extend(last.client);
    audits.extend(last.audits);
    Ok(Local {
        client,
        audits,
        usage: task.usage().clone(),
    })
}

/// `render` (IF §8.8): the plane's rendering of a core decision, `RESPOND PAIR* BODY? (TRAILERS PAIR*)? END`.
/// Anything else in the answer (a forward, an intent, accounting) is a contract break: `NotDriven`.
pub fn render<K: Calls + ?Sized>(
    calls: &K,
    req: &PlaneIn<'_>,
    what: u32,
    arg: &[u8],
    effects: &dyn Effects,
) -> Result<Vec<ToClient>, SessionError> {
    let mut once = Once::default();
    let mut answer = Answer::default();
    calls
        .render(req, what, arg, &mut |out| {
            answer.take(&out, Origin::Render, &mut once, effects);
        })
        .map_err(SessionError::Port)?;
    if let Some(v) = answer.violation {
        return Err(SessionError::Violation(v));
    }
    let answer = answer.seal();
    if answer.forward.is_some()
        || answer.later
        || !answer.intents.is_empty()
        || answer.finish
        || !answer.usage.is_empty()
        || !answer.expects.is_empty()
        || answer.attempt.is_some()
    {
        return Err(SessionError::NotDriven);
    }
    Ok(answer.client)
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_session_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
mod output_window_tests {
    use super::OutputWindow;
    use std::sync::Arc;

    #[test]
    fn unread_output_declaration_is_consumed_by_its_own_window() {
        let mut window = OutputWindow::default();
        window.said_unread();
        assert!(window.cut(false).is_none());
        window.state(Arc::from("text/plain"), b"screen this".as_slice().into());
        let (_, text) = window
            .cut(true)
            .expect("the next window states all its content");
        assert_eq!(text.as_slice(), b"screen this");
    }
}
