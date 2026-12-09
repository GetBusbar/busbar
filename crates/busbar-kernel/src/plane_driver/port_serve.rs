// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! One whole session over the plane port (IF §8.6, §11.3, §12.4, §12.11; PLANE-DRIVER.md slice 9): [`run_session`]
//! composes what slices 2-8 built. `request`; the intents of every answer resolved ([`Task::resolve`]); a FORWARD
//! walked over the members ([`run_attempts`]), and when no member is left the plane told (`P_EXHAUSTED`, one
//! REFUSAL) so it renders the failure, with core's own text when it renders nothing; `end`; and the books
//! ([`Books`]): the AUDIT rows as they come and the unit's end, `Failed` when the plane or the session broke.
//!
//! [`UnitBooks`] is the production books over [`PortMoney`] and the unit's [`UnitCtx`] (the HTTP route's call
//! site); [`AuditOnly`] is the books of a session that is not a billed unit (a line). [`TicketGate`] is the
//! production [`TicketDoor`] over [`Tickets`] under the plane instance's own binding.
//!
//! The plane's calls are direct synchronous entries; [`run_session`] is a future that makes them on the request's
//! own task and awaits the walk, the far end, the store and the client between them. It is generic over the walk
//! (`M`) and the carrier (`S`), so none of those seams boxes a future.
//!
//! Every USAGE the session accepts reaches the books as it is accepted ([`Books::running`], driven by
//! [`Metered`]), and a session bills exactly the usage it accepted, once, whatever its ending (P087B). A
//! running checkpoint's `Cut` (the unit reached its spend ceiling) ends the session at the next point it
//! would go on (BUDGET-CUT: [`super::port_session::within_budget`], refused `R_BUDGET`): the crossing
//! report is billed as stated (the ceiling never rewrites what the provider stated), nothing after it is
//! served or billed. A session whose crossing report is its last (its END piece) simply ends.

use busbar_plugin_sdk::fail::fact::FACT_UNSENT;
use busbar_plugin_sdk::fail::refused::{R_BAD_CREDENTIAL, R_NOT_FOUND, R_NO_ROUTE};
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::plane::{FROM_CORE, P_EXHAUSTED, W_UPSTREAM};
use busbar_plugin_sdk::records::{Reply, Writer as _};
use busbar_ports::plane::PlaneIn;
use busbar_ports::FactVal;
use std::future::Future;
use std::sync::Arc;

use super::port_auth::{plain_refusal, TicketDoor};
use super::port_carrier::{write_channels, CarrierSession, Mapped};
use super::port_intents::{Detach, Namespace, Resolver};
use super::port_money::{AuditRow, PortMoney};
use super::port_session::{
    hand_out, screen_out, Answer, Calls, ClientSink, Effects, Forward, OutputWindow, SessionError,
    Task, ToClient, Violation,
};
use super::port_upstream::{run_attempts, Attempted, Members, UpSend, Wants};
use super::usage::{Ending, SessionUsage, UsageInvalid};
use super::AuditSink;
use crate::media::unit::{walk_failed_resource, WalkFailed, MEDIA_SESSION_WALK_FAILED};
use crate::plane_grants::{TicketAdmitted, TicketDenied, Tickets};
use crate::refusal::{ClientRefusal, RefusalMap};
use crate::teller::UnitCtx;

/// Where a session's accounting goes. Synchronous (no implementation waits); `Sync` because a session's books are
/// borrowed across the awaits of its task.
pub trait Books: Sync {
    /// The session's end: `End` after `end` ran, `Failed` when the plane or the session broke.
    fn ended(&self, ending: Ending, usage: &SessionUsage);
    /// One AUDIT row for the session: one the plane stated, once its instance's limiter admitted it
    /// ([`Self::stated`]), or one core states about the session.
    fn audit(&self, row: &AuditRow);

    /// One AUDIT row core states about the session that the audit chain takes AT ONCE, never kept
    /// in the unit's custody until it retires: a held media session's open (and a refusal of one),
    /// which the operator reads while the session lasts. Default: [`Self::audit`].
    fn audit_now(&self, row: &AuditRow) {
        self.audit(row);
    }

    /// One AUDIT row the plane stated in an answer (the session loop's `absorb`). The books every driven session is wrapped in
    /// ([`super::stated_audit::Stated`]) pass it through the instance's stated-audit limiter first. Default:
    /// [`Self::audit`].
    fn stated(&self, row: &AuditRow) {
        self.audit(row);
    }

    /// Whether [`Self::audit`] writes a row now. A pending admission not yet admitted holds no unit and writes
    /// none: a row the plane states then goes through the audit-only path instead ([`super::stated_audit`]), so
    /// no stated row is dropped. Default: it does.
    fn holds_audit(&self) -> bool {
        true
    }

    /// The end user the plane projected on its request answer (PJ_END_USER), once. Default: kept nowhere.
    fn end_user(&self, _user: &str) {}

    /// The session accepted a USAGE: its usage as it now stands goes to the money at once (a running
    /// checkpoint), so a session that never reaches its end, or whose final report cannot be priced, bills
    /// what it accepted (P087B). The money's answer, when there is one. Default: not billed.
    fn running(&self, _usage: &SessionUsage) -> Option<super::Checkpoint> {
        None
    }

    /// [`Self::ended`], where `taken` is the money's answer to the last running checkpoint, taken of exactly
    /// `usage`: the end does not ask the money again. Default: [`Self::ended`].
    fn closed(&self, ending: Ending, usage: &SessionUsage, taken: Option<super::Checkpoint>) {
        let _ = taken;
        self.ended(ending, usage);
    }

    /// The session refused a USAGE the plane stated (`why`); the refused report is never billed and is
    /// audited (a class the plane did not declare once, as `usage`'s [`SessionUsage::undeclared`] names
    /// it). Called before the session's `Failed` end. Default: kept nowhere.
    fn refused(&self, _why: UsageInvalid, _usage: &SessionUsage) {}

    /// The session's far end is being dialled: the unit has run. Default: kept nowhere.
    fn dialled(&self) {}

    /// The session committed a live message session (an upgrade the relay carries): from here a running
    /// checkpoint that dries a hard budget limit of its unit cuts it (SESSION-BUDGET-CUT). Default: kept
    /// nowhere.
    fn live(&self) {}

    /// The accepted session's far end failed (its connection broke, it closed at its own fault, or its description
    /// was refused), not its caller and not core: with no metered unit recorded yet, the session's hold is
    /// released (C-45). Default: kept nowhere.
    fn far_end_failed(&self) {}
}

/// The books of a billed unit: the end through the unit's money seam, audit rows under the verified principal.
pub struct UnitBooks<'a> {
    money: &'a PortMoney,
    ctx: &'a UnitCtx,
    principal: Option<&'a str>,
    journal: Option<&'a dyn super::HookJournal>,
}

impl<'a> UnitBooks<'a> {
    #[must_use]
    pub fn new(money: &'a PortMoney, ctx: &'a UnitCtx, principal: Option<&'a str>) -> Self {
        Self {
            money,
            ctx,
            principal,
            journal: None,
        }
    }

    /// The node's journal, told the end user the plane projects (`records.user`, ADMIN-API-1.6 §3.5).
    #[must_use]
    pub fn with_journal(mut self, journal: Option<&'a dyn super::HookJournal>) -> Self {
        self.journal = journal;
        self
    }
}

impl Books for UnitBooks<'_> {
    fn ended(&self, ending: Ending, usage: &SessionUsage) {
        self.money.ended(self.ctx, ending, usage, self.principal);
    }

    fn running(&self, usage: &SessionUsage) -> Option<super::Checkpoint> {
        Some(self.money.running(self.ctx, usage))
    }

    fn closed(&self, ending: Ending, usage: &SessionUsage, taken: Option<super::Checkpoint>) {
        self.money
            .ended_taken(self.ctx, ending, usage, taken, self.principal);
    }

    fn refused(&self, why: UsageInvalid, usage: &SessionUsage) {
        self.money.refused(self.ctx, why, usage, self.principal);
    }

    fn dialled(&self) {
        self.money.dialled(self.ctx);
    }

    fn live(&self) {
        self.money.session_live(self.ctx);
    }

    fn far_end_failed(&self) {
        self.money.far_end_failed(self.ctx);
    }

    fn audit(&self, row: &AuditRow) {
        if self
            .money
            .audit_for(self.ctx.key, row, self.principal)
            .is_err()
        {
            tracing::warn!(action = &*row.action, "a plane audit row was not accepted");
        }
    }

    fn audit_now(&self, row: &AuditRow) {
        if self
            .money
            .audit_now_for(self.ctx.key, row, self.principal)
            .is_err()
        {
            tracing::warn!(action = &*row.action, "a plane audit row was not accepted");
        }
    }

    fn end_user(&self, user: &str) {
        if let Some(journal) = self.journal.filter(|journal| journal.keeps_end_user()) {
            journal.end_user(self.ctx.key, user);
        }
    }
}

/// The books of a session that is not a billed unit: AUDIT rows only, usage is not billed.
pub struct AuditOnly<'a> {
    pub sink: &'a dyn AuditSink,
    pub principal: Option<&'a str>,
}

impl Books for AuditOnly<'_> {
    fn ended(&self, _: Ending, _: &SessionUsage) {}

    fn audit(&self, row: &AuditRow) {
        if super::port_money::write_audit(self.sink, row, self.principal).is_err() {
            tracing::warn!(action = &*row.action, "a plane audit row was not accepted");
        }
    }
}

/// The production [`TicketDoor`]: the ticket store asked as the plane instance (plugin and configured name), so a
/// ticket another instance sealed does not open (§12.11).
pub struct TicketGate {
    tickets: Arc<dyn Tickets>,
    who: Namespace,
}

impl TicketGate {
    #[must_use]
    pub fn new(tickets: Arc<dyn Tickets>, who: Namespace) -> Self {
        Self { tickets, who }
    }
}

impl TicketDoor for TicketGate {
    fn is_ticket(&self, credential: &str) -> bool {
        self.tickets.is_ticket(credential)
    }

    fn admit<'a>(
        &'a self,
        audience: &'a str,
        credential: &'a str,
        now_s: u64,
    ) -> BoxFut<'a, Result<TicketAdmitted, TicketDenied>> {
        Box::pin(async move {
            let who = self.who.caller();
            self.tickets.admit(&who, audience, credential, now_s).await
        })
    }
}

/// A walk and a carrier that do not exist: the `M` and `S` of a session that walks nothing (its `members` and
/// `send` are `None`). It has no values, so none of its methods can run.
pub enum NoWalk {}

impl Members for NoWalk {
    async fn next(&mut self, _wants: &Wants) -> Option<super::port_upstream::Candidate> {
        match *self {}
    }
    fn declined(&mut self, _member: &super::port_upstream::Candidate) {
        match *self {}
    }
    fn failed(
        &mut self,
        _member: &super::port_upstream::Candidate,
        _failure: &super::port_upstream::Failure,
    ) {
        match *self {}
    }
    fn served(&mut self, _member: &super::port_upstream::Candidate) {
        match *self {}
    }
}

impl UpSend for NoWalk {
    type Rest<'a> = super::port_upstream::Whole;

    async fn open<'a>(
        &'a mut self,
        _member: &'a super::port_upstream::Candidate,
        _exchange: super::port_session::UpExchange,
    ) -> Result<super::port_upstream::UpOpen<Self::Rest<'a>>, super::port_upstream::SendFailed>
    {
        match *self {}
    }
}

/// What one session needs besides the plane: `M` is its member walk and `S` its carrier ([`NoWalk`] when it has
/// none), both static.
pub struct Drive<'a, M: Members = NoWalk, S: UpSend = NoWalk> {
    pub resolver: &'a Resolver<'a>,
    /// The member walk and the far end; both or neither. A FORWARD with neither is `NotDriven`.
    pub members: Option<&'a mut M>,
    pub send: Option<&'a mut S>,
    /// The protocol word (wire format) the plane's `upstream` is asked in.
    pub protocol: &'a str,
    pub refusals: &'a dyn RefusalMap,
    pub effects: &'a dyn Effects,
    pub books: &'a dyn Books,
    /// The carrier of this request: CHANNEL intents attach through it, EX_MSG writes go to the channels it attached,
    /// and a session that holds a channel, a media bridge, a wake time or a DETACH is pumped until it ends
    /// ([`CarrierSession::pump`]). `None` = no carrier: a CHANNEL is `P_ERROR` and the session ends with its walk.
    pub carrier: Option<&'a CarrierSession>,
}

/// A [`Drive`] without its walk: what a step that never touches the walk borrows across an await (a borrow of the
/// whole `Drive` would make the session's future `Send` only for a `Sync` walk).
#[derive(Clone, Copy)]
struct Seams<'a> {
    resolver: &'a Resolver<'a>,
    refusals: &'a dyn RefusalMap,
    effects: &'a dyn Effects,
    books: &'a dyn Books,
}

impl<'a, M: Members, S: UpSend> Drive<'a, M, S> {
    fn seams(&self) -> Seams<'a> {
        Seams {
            resolver: self.resolver,
            refusals: self.refusals,
            effects: self.effects,
            books: self.books,
        }
    }
}

/// One session of a seat's plane, everything but its walk: handed to [`super::port_egress::PortUpstream::walk`],
/// which runs it over the walk's own members and carrier, so the session is compiled for them (static calls).
pub struct SessionRun<'a> {
    pub port: &'a dyn busbar_ports::plane::PlanePort,
    pub req: &'a PlaneIn<'a>,
    pub body: &'a [u8],
    pub resolver: &'a Resolver<'a>,
    pub protocol: &'a str,
    pub refusals: &'a dyn RefusalMap,
    pub effects: &'a dyn Effects,
    pub books: &'a dyn Books,
    pub carrier: Option<&'a CarrierSession>,
    /// The request's admitted head as it arrived, carriers included: core's own read, never lent to the plane. Only a
    /// walk of a Caller-source member set captures anything of it (its carrier lines, CALLER-KEY rule 5); `None`
    /// for a line or a recovery poll.
    pub head: Option<&'a super::port::HttpIn>,
}

impl<'a> SessionRun<'a> {
    /// The session to its end over `members` and `send`.
    ///
    /// # Errors
    /// As [`run_session`].
    pub fn run<'m, M: Members, S: UpSend>(
        self,
        members: &'m mut M,
        send: &'m mut S,
    ) -> impl Future<Output = Result<Ran, SessionError>> + Send + use<'a, 'm, M, S>
    where
        'a: 'm,
    {
        self.drive(Some(members), Some(send))
    }

    /// The session to its end with no walk: a FORWARD is `NotDriven`.
    ///
    /// # Errors
    /// As [`run_session`].
    pub fn alone(self) -> impl Future<Output = Result<Ran, SessionError>> + Send + use<'a> {
        self.drive::<NoWalk, NoWalk>(None, None)
    }

    /// `Send` is stated here, where the walk's types are still generic: a caller's future that holds this one is
    /// then `Send` without the compiler re-proving it through every borrow the session holds.
    fn drive<'m, M: Members, S: UpSend>(
        self,
        members: Option<&'m mut M>,
        send: Option<&'m mut S>,
    ) -> impl Future<Output = Result<Ran, SessionError>> + Send + use<'a, 'm, M, S>
    where
        'a: 'm,
    {
        run_session(
            self.port,
            self.req,
            self.body,
            Drive {
                resolver: self.resolver,
                members,
                send,
                protocol: self.protocol,
                refusals: self.refusals,
                effects: self.effects,
                books: self.books,
                carrier: self.carrier,
            },
        )
    }
}

/// What a session produced.
#[derive(Debug, Default)]
pub struct Ran {
    /// What the client sees, in order.
    pub client: Vec<ToClient>,
    /// The last USAGE per (class, source) the session stated.
    pub usage: SessionUsage,
    /// The member that served, when a FORWARD was walked.
    pub member: Option<Box<str>>,
    pub attempts: u32,
    /// The walk found no member: the plane was told and its rendering (or core's text) is in `client`.
    pub exhausted: bool,
    /// Generic refusal delivered by the walk.
    pub(super) walk_refusal: Option<u32>,
    /// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md section 3): the unit's output gates refused what the member
    /// answered before any of it went out; the refusal's code. Its rendering is in `client`, and the unit
    /// ends `rejected_by_gate`.
    pub rejected_by_gate: Option<u32>,
    /// OUTPUT-GATE: what the plane stated of the client items this session hands out outside an upstream reply
    /// (a local answer, a command, a carrier's message, the END answer), screened as they go out ([`release`]).
    pub(super) output: OutputWindow,
    /// WAKE_AT and DETACH, for the session loop (slice 7's left list).
    pub wake_at: Option<u64>,
    pub detach: Option<Detach>,
    /// The plane answered FINISH.
    pub finished: bool,
    /// The label facts of the session's request answer ([`labels_of`]): what core copies, opaque,
    /// into the unit's request-log record as `attr.<name>`.
    pub labels: Labels,
    /// Answer first: the FORWARD a held session's plane stated after its client response was complete
    /// ([`Task::answered_first`]); the pump hands it back here and the session walks it, then is held again.
    pub(super) late_forward: Option<Forward>,
    /// When the session's hold began ([`CarrierSession::pump`]): a hold that resumes after a walk keeps its
    /// bound.
    pub(super) held_since: Option<std::time::Instant>,
    /// MEDIA-ANSWER-FIRST R6: core ended the session after its client response was complete (no FORWARD within
    /// the window, or a walk that served no member): the unit's outcome, elected once, beside the answer the
    /// client already has.
    pub(super) after_answer: Option<super::timing::Reason>,
    /// MEDIA-ANSWER-FIRST R2: the caller's pieces the inert window did not deliver to the plane.
    pub(super) inert_dropped: u64,
}

/// A unit's label facts: each FK_LABEL fact (D_FACT_KEY) its plane stated, under the name the
/// plane declared for its key, in the order stated. Core reads no word of a name or a value
/// (docs/plugin-interface-1.6-growth.md, `D_FACT_KEY`: "core may copy it, opaque, into
/// audit/usage/export attributes `attr.<name>`").
pub type Labels = Vec<(Box<str>, FactVal)>;

/// The label facts among `facts`, by the plane's declared `keys` (key, FK_* flags, name): a fact
/// whose key is not declared FK_LABEL is not one, and a key stated twice keeps its first value. A
/// plane that declares no label fact costs one pass over its keys and nothing else.
pub(super) fn labels_of(keys: &[(u32, u32, Box<str>)], facts: &[(u32, FactVal)]) -> Labels {
    use busbar_plugin_sdk::plane::FK_LABEL;
    let mut labels = Labels::new();
    if facts.is_empty() || keys.iter().all(|(_, flags, _)| flags & FK_LABEL == 0) {
        return labels;
    }
    for (key, value) in facts {
        let Some((_, _, name)) = keys
            .iter()
            .find(|(declared, flags, _)| declared == key && flags & FK_LABEL != 0)
        else {
            continue;
        };
        if labels.iter().any(|(held, _)| held == name) {
            continue;
        }
        labels.push((name.clone(), value.clone()));
    }
    labels
}

pub(super) fn absorb(
    ran: &mut Ran,
    forward: &mut Option<Forward>,
    answers: impl IntoIterator<Item = Answer>,
    books: &dyn Books,
) {
    for answer in answers {
        ran.client.extend(answer.client);
        if let Some((content_type, bytes)) = answer.output {
            ran.output.state(content_type, bytes);
        }
        if answer.unread {
            ran.output.said_unread();
        }
        for row in &answer.audits {
            books.stated(row);
        }
        if forward.is_none() {
            *forward = answer.forward;
        }
        if answer.wake_at.is_some() {
            ran.wake_at = answer.wake_at;
        }
        if let Some(detach) = answer.detach {
            match ran.detach.as_mut() {
                Some(held) => held.merge(detach),
                None => ran.detach = Some(detach),
            }
        }
        ran.finished |= answer.finish;
    }
}

/// Runs one session to its end. An error after the session began is booked as `Failed`.
///
/// # Errors
/// The plane refused, failed or faulted, broke a once rule, or stated a FORWARD with nothing to walk.
///
/// GEMLEAK: at its end, ONCE, a run its WORK_OPEN opened whose session was not served (its walk exhausted, or
/// core ended the session) and never dialled the far end is closed unread (`Resolver::walk_ended`).
pub async fn run_session<K: Calls + ?Sized, M: Members, S: UpSend>(
    calls: &K,
    req: &PlaneIn<'_>,
    body: &[u8],
    drive: Drive<'_, M, S>,
) -> Result<Ran, SessionError> {
    let resolver = drive.resolver;
    let ran = run_session_once(calls, req, body, drive).await;
    // Not served is every end but a served one: an exhausted walk, and every session core ended (NotDriven,
    // forward_walk_refused, Cut, Violation, a plane failure). The far end is guarded by `reached`.
    resolver.walk_ended(!matches!(&ran, Ok(done) if !done.exhausted));
    ran
}

async fn run_session_once<K: Calls + ?Sized, M: Members, S: UpSend>(
    calls: &K,
    req: &PlaneIn<'_>,
    body: &[u8],
    mut drive: Drive<'_, M, S>,
) -> Result<Ran, SessionError> {
    if let Some(pending) = drive.effects.admission() {
        return run_pending_session(calls, req, body, drive, pending).await;
    }
    if let Some(hooks) = drive
        .effects
        .hooks()
        .filter(|hooks| hooks.binder.active(req.route))
    {
        return run_hook_session(calls, req, body, drive, hooks).await;
    }
    let (mut task, first) =
        Task::begin_booked(calls, req, body, drive.effects, drive.books, drive.resolver)?;
    if let Some(user) = end_user_of(&first) {
        drive.books.end_user(user);
    }
    match drive_task(&mut task, first, req, body, &mut drive).await {
        Ok(ran) => Ok(ran),
        Err(error) => {
            media_refused(drive.books, &mut task);
            failed(drive.books, &task, &error);
            Err(error)
        }
    }
}

/// A request a credential core issued for one member of the route's walk kind admitted ([`Effects::issued_member`])
/// walks that member and no other: a FORWARD whose walk ([`Wants::walk_selector`]: W_MEMBER, else W_UPSTREAM)
/// names another member, or none (the registration default is not the member it was issued for), is refused here,
/// before the walk resolves, before anything is charged and before any upstream byte, with the one 401 a
/// credential issued for another resource gets at admission (`R_BAD_CREDENTIAL`). Kinds and members compare as
/// opaque text; any other admission is untouched.
pub(super) fn issued_walk(
    effects: &dyn Effects,
    route: u32,
    wants: &Wants,
) -> Result<(), SessionError> {
    let Some(member) = effects.issued_member() else {
        return Ok(());
    };
    if wants.walk_selector() == Some(member) {
        return Ok(());
    }
    tracing::info!(
        audit = "issued_member_refused",
        route,
        "issued credential refused: the request walks a member it was not issued for"
    );
    Err(SessionError::CoreRefused(R_BAD_CREDENTIAL))
}

/// A session its route's media rule dropped (`Once::media`): its `media_session_refused` row on `books`, once.
fn media_refused<K: Calls + ?Sized>(books: &dyn Books, task: &mut Task<'_, K>) {
    if let Some(row) = task.take_media_refusal() {
        books.audit(&row);
    }
}

/// A session that ended after it began with no answer of its own: a USAGE it refused is audited (never billed),
/// then it ends once, billing the usage it accepted before it ended (P087B). An end core decided (a running-unit
/// refusal such as the budget cut `R_BUDGET`, the client side's core-decided cut, or an admission core withdrew)
/// is `CoreEnded`, whose fee the plane reported stays charged; every other end is the plane's or the session's
/// break, `Failed`, which gives back every fee leg (!3860).
fn failed<K: Calls + ?Sized>(books: &dyn Books, task: &Task<'_, K>, error: &SessionError) {
    let usage = task.usage();
    if let SessionError::Violation(Violation::Usage(why)) = error {
        books.refused(*why, usage);
    }
    let core_ended = matches!(error, SessionError::CoreRefused(_) | SessionError::Cut)
        || task.admission_withdrawn();
    let ending = if core_ended {
        Ending::CoreEnded
    } else {
        Ending::Failed
    };
    books.ended(ending, usage);
}

async fn run_pending_session<K: Calls + ?Sized, M: Members, S: UpSend>(
    calls: &K,
    req: &PlaneIn<'_>,
    body: &[u8],
    mut drive: Drive<'_, M, S>,
    pending: &super::port_admission::Pending,
) -> Result<Ran, SessionError> {
    use super::port_hooks::stage::{self, Buffered, Observed, When};
    // Holds the EMITs of answers that state no write: an answer's own STORE, DELETE and COMMIT keep
    // its EMITs with it until `drive_answers` applied them (`Buffered::release_for`).
    let buffered = Buffered::new(drive.effects);
    // Which step of the pending admission a failure ended in: the request is then answered as
    // failed (`port::drive_session`), and this line says where.
    let at = |step: &'static str| {
        move |error: SessionError| {
            tracing::warn!(
                step,
                ?error,
                "a pending admission ended before its unit opened"
            );
            error
        }
    };
    let (mut task, first) =
        Task::begin_booked(calls, req, body, &buffered, drive.books, drive.resolver)
            .map_err(at("begin"))?;
    let outcome = async {
        // A route that binds no hook has nothing between its walk and its money to show the
        // request to: its screen holds every write, and asks nothing of the plane's answers that
        // only a hook needs.
        let hooked = drive
            .effects
            .hooks()
            .is_some_and(|hooks| hooks.binder.active(req.route));
        let mut answers = task.lend_answers();
        let screened = if hooked {
            task.resolve_before_hooks(first, &mut answers, drive.resolver, &buffered)
                .await
        } else {
            task.resolve_before_admission(first, &mut answers, drive.resolver, &buffered)
                .await
        };
        screened.map_err(at("screen"))?;
        // The walk: a FORWARD's, else MEDIA-ANSWER-FIRST's (INTERFACE-MOVE row 25). A session whose answers accept
        // an offer (RV_ACCEPT) and state no FORWARD answers its caller before it can forward, yet its unit's one
        // admission is taken now: on the walk its plane stated beside the accept, read once (`Task::accept_walk`;
        // the plane's statement is the one source of the walk's member). The key's grant and the money are judged
        // on that member here; an issued credential still walks only its member (`issued_walk`, which refuses an
        // accept naming another or none); a later FORWARD must restate that same walk or the session refuses it
        // (`Task::checked`). An accept naming no member admits the route's unnamed walk, never a member named later.
        // The hook stage is shown a FORWARD's walk only (`stage::enforce`), so a hooked route never admits an
        // answer-first walk: validation refuses a media route that hooks reach (BUSBAR-3174), and one that reaches a
        // session anyway is refused here, before any hook is heard and before anything is charged.
        let wants = match answers
            .iter()
            .find_map(|answer| answer.forward.as_ref())
            .map(|forward| forward.walk().clone())
        {
            Some(forwarded) => Some(forwarded),
            None => match task.answers_first_walk() {
                Some(_) if hooked => {
                    return Err(at("an answer-first walk on a hooked route")(
                        SessionError::HookPrerequisite,
                    ));
                }
                accepted => accepted,
            },
        };
        // A credential issued for one member walks that member alone: refused before the walk
        // resolves, before any hook is shown the request and before anything is charged.
        if let Some(wants) = &wants {
            issued_walk(drive.effects, req.route, wants)?;
        }
        // The request's one admission, in four steps and in this order. (1) Its walk is
        // resolved and the key's grant of it judged: a key that may not take the walk is
        // refused here and no hook is shown its request. (2) The route's hooks, when it has
        // any: a hook that refuses has spoken before any unit is opened and before anything is
        // charged, and its refusal drops `resolved` with the monetary callback never run.
        // (3) The member the walk dials first is chosen. (4) The money: the unit is opened and
        // held at that member's price. A route with no hook goes from (1) to (3) with nothing
        // between them: no stage is built, nothing is allocated, no hook is called.
        let resolved = pending
            .resolve_walk(
                drive.members.as_deref_mut(),
                wants.as_ref(),
                task.request_declaration().map_err(at("declaration"))?,
                drive.effects.issued_member().is_some(),
            )
            .map_err(at("walk"))?;
        let stage = match drive
            .effects
            .hooks()
            .filter(|hooks| hooks.binder.active(req.route))
        {
            Some(hooks) => Some(
                stage::enforce(
                    hooks,
                    &mut task,
                    &mut answers,
                    req,
                    &mut drive,
                    &buffered,
                    When::BeforeMoney,
                )
                .await?,
            ),
            None => None,
        };
        // Taken before the money is asked: a money refusal ends the request's admission.
        let completion = stage.as_ref().and_then(|stage| stage.completion());
        // The unit of work's estimates, known now: the operator's expectation of each declared
        // thing. The money holds them on every budget of a unit they reach and, priced at the
        // member chosen below, on every spend budget; none known holds nothing, and such a budget
        // is settle-only.
        let estimates = {
            let (_, classes) = calls.usage_metadata();
            super::usage::UnitEstimates::of(&classes)
        };
        // CHOOSE MEMBER: the walk picks the member it dials first now, after its hooks and before
        // its money, so the admission holds at that member's price. A walk that cannot know its
        // member before the call holds its dearest candidate's.
        let hold = match (drive.members.as_deref_mut(), wants.as_ref()) {
            (Some(members), Some(wants)) if resolved.walks() => members.choose(wants).await,
            _ => super::port_upstream::RoutedHold::Unrouted,
        };
        let resolved = resolved.estimated(estimates).held_at(hold);
        if let Err(error) = pending.admit_money(drive.members.as_deref_mut(), resolved) {
            if let (Some(stage), SessionError::AdmissionRefused(refusal)) = (&stage, &error) {
                stage.money_refused(refusal.status, completion.as_ref());
            }
            return Err(at("money")(error));
        }
        task.bind_admission(pending)?;
        if let Some(stage) = &stage {
            // The unit is open: the records its hooks made reach its journal now.
            stage.unit_opened();
        }
        if let Some(user) = answers.iter().find_map(end_user_of) {
            drive.books.end_user(user);
        }
        if let Some(stage) = stage {
            let observed = Observed::new(drive.effects, stage, req.route, drive.refusals);
            buffered.release();
            // Resolved under the unit's metering (`drive_answers`).
            let mut allowed = Drive {
                resolver: drive.resolver,
                members: drive.members.take(),
                send: drive.send.take(),
                protocol: drive.protocol,
                refusals: drive.refusals,
                effects: &observed,
                books: drive.books,
                carrier: drive.carrier,
            };
            drive_answers(&mut task, answers, req, body, &mut allowed).await
        } else {
            buffered.release();
            // Resolved under the unit's metering (`drive_answers`).
            drive_answers(&mut task, answers, req, body, &mut drive).await
        }
    }
    .await;
    if let Err(error) = &outcome {
        media_refused(drive.books, &mut task);
        failed(drive.books, &task, error);
    }
    outcome
}

async fn run_hook_session<K: Calls + ?Sized, M: Members, S: UpSend>(
    calls: &K,
    req: &PlaneIn<'_>,
    body: &[u8],
    mut drive: Drive<'_, M, S>,
    hooks: &super::port_hooks::Invocation,
) -> Result<Ran, SessionError> {
    use super::port_hooks::stage::{self, Buffered, Observed, When};
    // A route that opens no unit has no money for an awaited write to move before its hooks:
    // its screen holds that write (a ticket the plane mints) until they allow the request.
    let unbilled = drive
        .effects
        .invocation()
        .ok_or(SessionError::HookPrerequisite)?
        .opens_no_unit();
    // Holds the EMITs of answers that state no write: an answer's own STORE, DELETE and COMMIT keep
    // its EMITs with it until the allowed stage applied them (`Buffered::release_for`).
    let buffered = Buffered::new(drive.effects);
    let (mut task, first) =
        Task::begin_booked(calls, req, body, &buffered, drive.books, drive.resolver)?;
    if let Some(user) = end_user_of(&first) {
        drive.books.end_user(user);
    }
    let outcome = async {
        let mut answers = task.lend_answers();
        if hooks.binder.enforcing(req.route) && unbilled {
            task.resolve_before_unbilled_hooks(first, &mut answers, drive.resolver, &buffered)
                .await?;
        } else if hooks.binder.enforcing(req.route) {
            task.resolve_before_hooks(first, &mut answers, drive.resolver, &buffered)
                .await?;
        } else {
            task.resolve(first, &mut answers, drive.resolver, &buffered)
                .await?;
        }
        // This request's unit was open before its session began (it is not a pending admission).
        let stage = stage::enforce(
            hooks,
            &mut task,
            &mut answers,
            req,
            &mut drive,
            &buffered,
            When::UnitOpen,
        )
        .await?;
        // What the hooks were shown: on the unbilled screen a held write's answers may not then
        // state a FORWARD they never saw (its walk would bypass their constraints).
        let held_unshown = unbilled
            && hooks.binder.enforcing(req.route)
            && answers.iter().all(|answer| answer.forward.is_none());
        let observed = Observed::new(drive.effects, stage, req.route, drive.refusals);
        buffered.release();
        let mut resolved = task.lend_answers();
        for answer in answers.drain(..) {
            point_carrier(drive.carrier, answer.forward.as_ref());
            task.resolve(answer, &mut resolved, drive.resolver, &observed)
                .await?;
        }
        task.hand_back_answers(answers);
        if held_unshown && resolved.iter().any(|answer| answer.forward.is_some()) {
            return Err(SessionError::NotDriven);
        }
        let mut allowed = Drive {
            resolver: drive.resolver,
            members: drive.members.take(),
            send: drive.send.take(),
            protocol: drive.protocol,
            refusals: drive.refusals,
            effects: &observed,
            books: drive.books,
            carrier: drive.carrier,
        };
        drive_answers(&mut task, resolved, req, body, &mut allowed).await
    }
    .await;
    if let Err(error) = &outcome {
        media_refused(drive.books, &mut task);
        failed(drive.books, &task, error);
    }
    outcome
}

/// The end user a plane projected on its request answer (PJ_END_USER), when it stated one.
fn end_user_of(first: &Answer) -> Option<&str> {
    first.facts.iter().find_map(|(key, value)| match value {
        FactVal::Text(user)
            if *key == busbar_plugin_sdk::fail::fact::PJ_END_USER && !user.is_empty() =>
        {
            Some(&**user)
        }
        _ => None,
    })
}

/// A carrier needs only the last text W_UPSTREAM, the same pin the walk reads from the FORWARD.
fn point_carrier(carrier: Option<&CarrierSession>, forward: Option<&Forward>) {
    let (Some(carrier), Some(forward)) = (carrier, forward) else {
        return;
    };
    if let Some(member) = forward
        .wants()
        .iter()
        .rev()
        .find_map(|(key, value)| match value {
            FactVal::Text(member) if *key == W_UPSTREAM => Some(member),
            _ => None,
        })
    {
        carrier.map.point(member);
    }
}

async fn drive_task<K: Calls + ?Sized, M: Members, S: UpSend>(
    task: &mut Task<'_, K>,
    first: Answer,
    req: &PlaneIn<'_>,
    body: &[u8],
    drive: &mut Drive<'_, M, S>,
) -> Result<Ran, SessionError> {
    let mut unresolved = task.lend_answers();
    unresolved.push(first);
    drive_answers(task, unresolved, req, body, drive).await
}

/// What the walk states of its end once no member is left ([`Members::retry_after`], [`Members::unsent`]).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct WalkEnd {
    /// The Retry-After the exhausted answer carries.
    wait: Option<u32>,
    /// Why the last attempt sent no request (a `FACT_UNSENT` value), named on the exhausted piece.
    unsent: Option<u32>,
    /// The refusal the walk's own judgement gives the unit ([`Members::refusal`]).
    refusal: Option<u32>,
    /// The `RF_CONNECT_URL` minted for the caller when the last member wanted the caller's own
    /// connection ([`Members::connect_required`]; empty = none could be).
    connect: Option<Box<str>>,
    /// The carrier of the last member, a Caller source refused for the caller's own key ([`Members::caller_carrier`]):
    /// named in the 401's one sentence (CALLER-KEY rule 7).
    carrier: Option<Box<str>>,
}

impl WalkEnd {
    /// A walk the request's money ended (a member's re-held price did not fit its spend budget) is refused
    /// with the budget's code; any other end is the walk's own judgement.
    fn of<M: Members + ?Sized>(members: &M, effects: &dyn Effects) -> Self {
        let over_budget = effects
            .admission()
            .is_some_and(super::port_admission::Pending::rehold_refused);
        Self {
            wait: members.retry_after(),
            unsent: members.unsent(),
            refusal: if over_budget {
                Some(busbar_plugin_sdk::fail::refused::R_BUDGET)
            } else {
                members.refusal()
            },
            connect: members
                .connect_required()
                .or_else(|| members.challenge_url()),
            carrier: members.caller_carrier(),
        }
    }
}

/// The walk of a FORWARD over `members` (recording each pick in the carrier's map when the session has one).
async fn walk<K: Calls + ?Sized, M: Members, S: UpSend>(
    task: &mut Task<'_, K>,
    wants: &Wants,
    wire_name: &str,
    members: &mut M,
    send: &mut S,
    (carrier, protocol, resolver, books, effects): (
        Option<&CarrierSession>,
        &str,
        &Resolver<'_>,
        &dyn Books,
        &dyn Effects,
    ),
) -> Result<(Attempted, WalkEnd), SessionError> {
    match carrier {
        Some(carrier) => {
            let mut mapped = Mapped::new(members, &carrier.map);
            let walked = run_attempts(
                task,
                wants,
                protocol,
                wire_name,
                &mut mapped,
                send,
                resolver,
                effects,
                books,
            )
            .await?;
            Ok((walked, WalkEnd::of(&mapped, effects)))
        }
        None => {
            let walked = run_attempts(
                task, wants, protocol, wire_name, members, send, resolver, effects, books,
            )
            .await?;
            Ok((walked, WalkEnd::of(&*members, effects)))
        }
    }
}

async fn answer_session<K: Calls + ?Sized, M: Members, S: UpSend>(
    task: &mut Task<'_, K>,
    mut answers: Vec<Answer>,
    req: &PlaneIn<'_>,
    body: &[u8],
    drive: &mut Drive<'_, M, S>,
) -> Result<Ran, SessionError> {
    let mut ran = Ran {
        labels: task.take_labels(),
        ..Ran::default()
    };
    let mut forward = None;
    // The answers a failed channel write provoked follow the written ones and never forward.
    let written = write_channels(
        task,
        &mut answers,
        drive.resolver,
        drive.effects,
        drive.books,
    )
    .await?;
    absorb(
        &mut ran,
        &mut forward,
        answers.drain(..written),
        drive.books,
    );
    absorb(&mut ran, &mut None, answers.drain(..), drive.books);
    task.hand_back_answers(answers);
    drive.effects.observed_usage(task.usage());
    release(task, req, body, drive.effects, &mut ran).await?;
    // The member a walk served: the held session after it sends the exchanges its plane opens there.
    let mut served: Option<Box<super::port_upstream::Candidate>> = None;
    // OUTPUT-GATE: a local answer its output gates refused is the unit's answer: nothing is forwarded.
    if ran.rejected_by_gate.is_some() {
        forward = None;
    }
    // Answer first: a held media session's plane may state its one FORWARD after the client response is
    // complete (`Task::answered_first`). The pump hands it back (`Ran::late_forward`), it is walked here exactly
    // as any FORWARD is, and the session is held again; this loops at most once more (one FORWARD a session).
    loop {
        // MEDIA-ANSWER-FIRST R5: the refusal a walk after the client response ended with (it served no member).
        let mut late_refusal: Option<(u32, WalkFailed)> = None;
        if let Some(forward) = forward.take() {
            let wants = forward.walk().clone();
            // Every walk (and command) of a request an issued credential admitted names its member.
            issued_walk(drive.effects, req.route, &wants)?;
            if task.is_command() {
                let answer = task.command(&wants, drive.protocol, drive.effects)?;
                let mut answers = task.lend_answers();
                task.resolve(answer, &mut answers, drive.resolver, drive.effects)
                    .await?;
                write_channels(
                    task,
                    &mut answers,
                    drive.resolver,
                    drive.effects,
                    drive.books,
                )
                .await?;
                absorb(&mut ran, &mut None, answers.drain(..), drive.books);
                task.hand_back_answers(answers);
                drive.effects.observed_usage(task.usage());
                release(task, req, body, drive.effects, &mut ran).await?;
            } else {
                let (Some(members), Some(send)) = (drive.members.take(), drive.send.take()) else {
                    return Err(SessionError::NotDriven);
                };
                let wire_name = wants.member.as_deref().unwrap_or_default();
                let seams = (
                    drive.carrier,
                    drive.protocol,
                    drive.resolver,
                    drive.books,
                    drive.effects,
                );
                let walked = walk(task, &wants, wire_name, &mut *members, &mut *send, seams).await;
                drive.members = Some(members);
                drive.send = Some(send);
                let (walked, end) = walked?;
                match walked {
                    Attempted::Served {
                        client,
                        member,
                        attempts,
                        target,
                        wake_at,
                        ..
                    } => {
                        served = Some(target);
                        // A wake its plane asked for on the served reply (a placed call's checkpoint wake) is
                        // the held session's, as `absorb` keeps a request answer's.
                        if wake_at.is_some() {
                            ran.wake_at = wake_at;
                        }
                        // MEDIA-ANSWER-FIRST R2: a member is admitted; the inert window is over.
                        task.admit_member();
                        // Screened window by window as the reply was fed (`port_upstream`).
                        ran.client.extend(client);
                        drive.effects.observed_usage(task.usage());
                        passed(drive.effects, &mut ran).await;
                        ran.member = Some(member);
                        ran.attempts = attempts;
                    }
                    // Core failed the exchange connect-required and the plane answered the client with it.
                    Attempted::Refused { client, attempts } => {
                        if task.answered_first() {
                            late_refusal = Some((
                                busbar_plugin_sdk::fail::refused::R_CONNECT_REQUIRED,
                                WalkFailed::MemberRefused,
                            ));
                        } else {
                            ran.walk_refusal =
                                Some(busbar_plugin_sdk::fail::refused::R_CONNECT_REQUIRED);
                        }
                        ran.client.extend(client);
                        drive.effects.observed_usage(task.usage());
                        // Core's own refusal, rendered: not content an output gate screens.
                        passed(drive.effects, &mut ran).await;
                        ran.attempts = attempts;
                    }
                    // The unit's output gates refused what the member answered: the refusal, rendered by the
                    // plane in the caller's protocol, is the unit's answer, and the member served (its cost stands).
                    Attempted::Blocked {
                        refusal,
                        member,
                        attempts,
                    } => {
                        // Answer first: the client response is complete; the refusal ends the session in-session
                        // (below), never rendered.
                        if task.answered_first() {
                            late_refusal = Some((refusal.code, WalkFailed::OutputGate));
                        } else {
                            ran.client.extend(task.render_refusal(
                                req,
                                body,
                                &refusal,
                                drive.effects,
                            ));
                        }
                        drive.effects.observed_usage(task.usage());
                        passed(drive.effects, &mut ran).await;
                        ran.member = Some(member);
                        ran.attempts = attempts;
                        ran.rejected_by_gate = Some(refusal.code);
                    }
                    Attempted::Exhausted {
                        attempts,
                        local_quota,
                    } => {
                        ran.attempts = attempts;
                        if task.answered_first() {
                            // MEDIA-ANSWER-FIRST R5: no P_EXHAUSTED, no rendering; the session ends below.
                            let code = walk_refusal(&end, local_quota);
                            late_refusal = Some((code, WalkFailed::of_exhausted(code, attempts)));
                        } else {
                            ran.exhausted = true;
                            exhausted(task, req, drive.seams(), &mut ran, end, local_quota).await?;
                            // Core's own refusal, rendered: not content an output gate screens.
                            ran.output.handed(&ran.client);
                        }
                    }
                }
            }
        } else if let Some(code) = drive.resolver.work_refused() {
            // 2A-sec ruling XD-REC259 c2, n1: the FORWARD core dropped at a WORK_OPEN it refused, beside it
            // (`Resolver::works`) or deferred (`Task::piece`), ends as an exhausted walk: no member dialled, the
            // work's refusal, P_EXHAUSTED.
            let end = WalkEnd {
                refusal: Some(code),
                ..WalkEnd::default()
            };
            ran.exhausted = true;
            exhausted(task, req, drive.seams(), &mut ran, end, false).await?;
            // Core's own refusal, rendered: not content an output gate screens.
            ran.output.handed(&ran.client);
        }
        // MEDIA-ANSWER-FIRST R5: a walk after the client response was complete that served no member ends the
        // session in-session: its bridges closed, its plane told why once, the unit settled by the walk's outcome.
        if let Some((code, cause)) = late_refusal {
            end_after_answer(task, &mut ran, drive.seams(), code, cause).await?;
            break;
        }
        let Some(carrier) = drive.carrier else {
            break;
        };
        // The walk's carrier and the member it served are lent to the held session ([`super::port_carrier::Follow`]).
        let follow = match (drive.send.as_deref_mut(), served.as_deref()) {
            (Some(send), Some(member)) => Some(super::port_carrier::Follow { send, member }),
            _ => None,
        };
        carrier
            .pump_with(
                task,
                &mut ran,
                drive.resolver,
                drive.effects,
                drive.books,
                follow,
            )
            .await?;
        let Some(late) = ran.late_forward.take() else {
            break;
        };
        // The route's hooks screened this request before its client response, shown no walk: core has no stage
        // to show them a walk mid-session, so a walk they never saw is never added (fail closed, never skipped).
        // It ends as a refused walk does after the response (R5): a policy refusal. A unit admitted with no walk
        // refuses its late FORWARD in the session's own check of every FORWARD against its admission
        // (`Task::checked`).
        if drive
            .effects
            .hooks()
            .is_some_and(|hooks| hooks.binder.active(req.route))
        {
            tracing::warn!(
                route = req.route,
                "a FORWARD after the response on a route with bound hooks is not walked"
            );
            end_after_answer(
                task,
                &mut ran,
                drive.seams(),
                busbar_plugin_sdk::fail::refused::R_POLICY,
                WalkFailed::Hooks,
            )
            .await?;
            break;
        }
        point_carrier(Some(carrier), Some(&late));
        forward = Some(late);
    }
    let mut last = task.end(drive.effects)?;
    // STORE, COMMIT and PUSH of the end answer apply; a session that has ended can be told no result.
    let end_intents = std::mem::take(&mut last.intents);
    if !end_intents.is_empty() {
        let (_, written) = drive
            .resolver
            .resolve(&end_intents, &last.lent, &mut task.held, &mut task.reads)
            .await;
        // Its EMITs leave once those writes are applied, never after a failed one.
        let ticket = last.emit_ticket();
        task.emits.after_writes(ticket, written, drive.effects);
    }
    absorb(&mut ran, &mut None, [last], drive.books);
    ran.usage = task.usage().clone();
    drive.effects.observed_usage(task.usage());
    release(task, req, body, drive.effects, &mut ran).await?;
    Ok(ran)
}

/// Hands on what `ran` holds for the client with nothing screened (an upstream reply its window screened
/// already, core's own refusal), and counts it as gone out.
async fn passed(effects: &dyn Effects, ran: &mut Ran) {
    let releasing = effects.client().is_some() && !ran.client.is_empty();
    hand_out(effects, &mut ran.client).await;
    ran.output.released |= releasing;
    ran.output.handed(&ran.client);
}

/// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md sections 3, 4, fail closed): hands on the client items the session's
/// own answers added to `ran` (a local answer, a command's, a carrier's, the END answer's) once the unit's
/// output gates allowed what the plane stated of them ([`screen_out`]). Refused before anything went out: the
/// refusal, rendered by the plane in the caller's protocol, is the unit's answer, as for a refused upstream
/// answer. Refused after: the items are dropped and the response ends with what was released. Once refused,
/// nothing the plane answers later reaches the client. A unit without an output gate screens nothing.
/// `task` is borrowed `&mut` across the gate call: its channels are `Send`, not `Sync`, so a shared borrow
/// held over an await would make the session's future not `Send`.
async fn release<K: Calls + ?Sized>(
    task: &mut Task<'_, K>,
    req: &PlaneIn<'_>,
    body: &[u8],
    effects: &dyn Effects,
    ran: &mut Ran,
) -> Result<(), SessionError> {
    let from = ran.output.counted.min(ran.client.len());
    if ran.rejected_by_gate.is_some() {
        ran.client.truncate(from);
    } else {
        let new = ran.client.get(from..).unwrap_or_default();
        match screen_out(effects, &mut ran.output, new).await {
            Ok(()) => {}
            Err(SessionError::HookRefused(refusal)) => {
                ran.rejected_by_gate = Some(refusal.code);
                if ran.output.released {
                    ran.client.truncate(from);
                } else {
                    ran.client.clear();
                    ran.client
                        .extend(task.render_refusal(req, body, &refusal, effects));
                }
            }
            Err(error) => return Err(error),
        }
    }
    passed(effects, ran).await;
    Ok(())
}

/// The session's effects with its money metered: every USAGE the session accepts goes to the books as it is
/// accepted (the effects are told the session's usage after every answer: [`Effects::observed_usage`]), once
/// per change, and a far end dialled is booked as run. Every other effect is the inner one's.
struct Metered<'e> {
    inner: &'e dyn Effects,
    books: &'e dyn Books,
    /// The usage revision the books last took, with the money's answer to it.
    taken: std::sync::Mutex<Option<(u64, Option<super::Checkpoint>)>>,
    /// The money answered `Cut` to one of the session's running checkpoints: the unit reached its spend
    /// ceiling and the session ends ([`super::port_session::within_budget`]). Once set it stays set.
    cut: std::sync::atomic::AtomicBool,
}

impl Metered<'_> {
    /// The money's answer to the last running checkpoint, when it was taken of exactly `usage`.
    fn taken(&self, usage: &SessionUsage) -> Option<super::Checkpoint> {
        let taken = *self
            .taken
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        taken
            .filter(|(revision, _)| *revision == usage.revision())
            .and_then(|(_, verdict)| verdict)
    }
}

impl Effects for Metered<'_> {
    fn admission_owner(&self) -> Option<&Arc<super::port_admission::Pending>> {
        self.inner.admission_owner()
    }
    fn data(&self) -> Option<&Arc<crate::auth::native_data::NativeDataPending>> {
        self.inner.data()
    }
    fn admission(&self) -> Option<&super::port_admission::Pending> {
        self.inner.admission()
    }
    fn hooks(&self) -> Option<&super::port_hooks::Invocation> {
        self.inner.hooks()
    }
    fn render_request(&self) -> Option<&crate::limits::process_admission::RequestLease> {
        self.inner.render_request()
    }
    fn issued_member(&self) -> Option<&str> {
        self.inner.issued_member()
    }
    fn routing(&self, attempt: u32, member: &str, remaining: Option<usize>, failed: Option<&str>) {
        self.inner.routing(attempt, member, remaining, failed);
    }
    fn response(&self, status: u16) {
        self.inner.response(status);
    }
    fn observed_usage(&self, usage: &SessionUsage) {
        self.inner.observed_usage(usage);
        if usage.is_empty() {
            return;
        }
        let mut taken = self
            .taken
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if taken.is_some_and(|(revision, _)| revision == usage.revision()) {
            return;
        }
        let verdict = self.books.running(usage);
        if verdict == Some(super::Checkpoint::Cut) {
            self.cut.store(true, std::sync::atomic::Ordering::Release);
        }
        *taken = Some((usage.revision(), verdict));
    }
    /// SECURITY-MONEY: cut when the money cut this session's unit, or when the inner effects report it cut: a
    /// cut is only ever added here, never hidden.
    fn budget_cut(&self) -> bool {
        self.cut.load(std::sync::atomic::Ordering::Acquire) || self.inner.budget_cut()
    }
    fn session_live(&self) {
        self.inner.session_live();
        self.books.live();
        // The usage already taken was judged as a request unit's: the next look asks the money again.
        *self
            .taken
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }
    fn dialled(&self) {
        self.inner.dialled();
        self.books.dialled();
    }
    fn invocation(&self) -> Option<&crate::host_services::InvocationContext> {
        self.inner.invocation()
    }
    fn emit(&self, carrier: u64, bytes: &[u8]) {
        self.inner.emit(carrier, bytes);
    }
    fn client(&self) -> Option<&dyn ClientSink> {
        self.inner.client()
    }
    fn screens_output(&self) -> bool {
        self.inner.screens_output()
    }
    fn output_window(&self) -> u64 {
        self.inner.output_window()
    }
    fn screen_output<'s>(
        &'s self,
        output: Option<(Arc<str>, busbar_contract::secure::SecureVec)>,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), SessionError>> + Send + 's>>
    {
        self.inner.screen_output(output)
    }
}

/// The session from its answers to its end, its effects [`Metered`]: on its end the books take the usage it
/// accepted, once ([`Books::closed`]). `unresolved` (a buffer lent by the task) holds its answers in order, their
/// intents still to resolve (an answer already resolved has none left): they are resolved here, under the
/// unit's metering, so a judgement of the unit's money an intent asks for before any walk (MEDIA-ANSWER-FIRST
/// R4, an accept on a session that has not forwarded) is the money's own.
async fn drive_answers<K: Calls + ?Sized, M: Members, S: UpSend>(
    task: &mut Task<'_, K>,
    mut unresolved: Vec<Answer>,
    req: &PlaneIn<'_>,
    body: &[u8],
    drive: &mut Drive<'_, M, S>,
) -> Result<Ran, SessionError> {
    let metered = Metered {
        inner: drive.effects,
        books: drive.books,
        taken: std::sync::Mutex::new(None),
        cut: std::sync::atomic::AtomicBool::new(false),
    };
    let mut metering = Drive {
        resolver: drive.resolver,
        members: drive.members.take(),
        send: drive.send.take(),
        protocol: drive.protocol,
        refusals: drive.refusals,
        effects: &metered,
        books: drive.books,
        carrier: drive.carrier,
    };
    let mut answers = task.lend_answers();
    for answer in unresolved.drain(..) {
        point_carrier(metering.carrier, answer.forward.as_ref());
        task.resolve(answer, &mut answers, metering.resolver, metering.effects)
            .await?;
    }
    task.hand_back_answers(unresolved);
    let ran = answer_session(task, answers, req, body, &mut metering).await?;
    drive
        .books
        .closed(Ending::End, &ran.usage, metered.taken(&ran.usage));
    Ok(ran)
}

/// No member is left: the plane is told (one REFUSAL, `P_EXHAUSTED`) and answers the client now. `end.wait` is
/// the walk's Retry-After (IF §12.3): the refusal's head carries it unless the plane already stated one (the
/// REFUSAL record has no field for it, so core stamps the head the client gets). `end.unsent`, when the walk's
/// last attempt sent no request, follows the REFUSAL as `FACT(FACT_UNSENT)`, naming why.
async fn exhausted<K: Calls + ?Sized>(
    task: &mut Task<'_, K>,
    req: &PlaneIn<'_>,
    drive: Seams<'_>,
    ran: &mut Ran,
    end: WalkEnd,
    local_quota: bool,
) -> Result<(), SessionError> {
    let WalkEnd {
        wait,
        unsent,
        refusal,
        connect,
        carrier,
    } = end;
    tracing::warn!(
        route = req.route,
        attempts = ran.attempts,
        ?unsent,
        ?refusal,
        local_quota,
        "the upstream walk exhausted without serving the request"
    );
    let code = if local_quota {
        busbar_plugin_sdk::fail::refused::R_RATE_LIMITED
    } else {
        refusal.unwrap_or(R_NO_ROUTE)
    };
    ran.walk_refusal = Some(code);
    // A walk no member of which is served by the provider its request names (W_PROVIDER, `R_NOT_FOUND`) is
    // answered as a name no route serves: 404 `no_destination`, as v1.5.5 answers an unknown member, never a
    // failed request (2A-sec W_PROVIDER ruling).
    let mut refusal = walk_end_refusal(drive.refusals, req.route, code);
    // A Caller-source member was refused for the caller's own key (CALLER-KEY rule 7): the one sentence names the
    // carrier (a configured field name, never a value) and the cause's published code: no key on it
    // (BUSBAR-4074), or the key on it refused (BUSBAR-4073).
    if let Some(field) = carrier {
        if code == busbar_plugin_sdk::fail::refused::R_AUTH_REQUIRED {
            refusal.text = crate::cold::far_end::caller_key_refusal_text(&field).into();
        } else if code == R_BAD_CREDENTIAL {
            refusal.text = crate::cold::far_end::caller_key_refused_text(&field).into();
        }
    }
    // A 401 never carries a Retry-After, whatever wait the walk stated (designer 2A-sec P2): a retry meets the
    // same refusal until the caller's credential changes.
    let wait = wait.filter(|_| {
        !matches!(
            code,
            busbar_plugin_sdk::fail::refused::R_AUTH_REQUIRED | R_BAD_CREDENTIAL
        )
    });
    let before = ran.client.len();
    let mut arg = Reply::new();
    // A walk that ended on a caller-mode member the caller holds no connection to carries the address
    // core minted for that caller after its R_CONNECT_REQUIRED (`connections::connect_required`).
    let encoded = crate::connections::connect_required(
        &mut arg,
        &refusal,
        connect.as_deref().unwrap_or_default(),
    )
    .and_then(|()| unsent.map_or(Ok(()), |class| arg.put_fact(FACT_UNSENT, u64::from(class))));
    if encoded.is_err() {
        ran.client.extend(plain_refusal(&refusal));
        stamp_retry_after(&mut ran.client[before..], wait);
        return Ok(());
    }
    let answer = task.piece(FROM_CORE, 0, P_EXHAUSTED, arg.as_bytes(), drive.effects)?;
    let mut answers = task.lend_answers();
    task.resolve(answer, &mut answers, drive.resolver, drive.effects)
        .await?;
    absorb(ran, &mut None, answers.drain(..), drive.books);
    task.hand_back_answers(answers);
    if ran.client.len() == before {
        ran.client.extend(plain_refusal(&refusal));
    }
    stamp_retry_after(&mut ran.client[before..], wait);
    Ok(())
}

/// The client refusal of a walk's end `code` ([`exhausted`]):
/// - `R_NOT_FOUND`, a provider no member serves (W_PROVIDER): 404 `no_destination`;
/// - `R_DENIED`, the caller's challenged re-authorizations at their cap (IF §12.12 C3): 403 with core's fixed
///   text. It is a walk end of core's own, never a generic row, so an auth or port refusal stating R_DENIED is
///   answered as before;
/// - any other code: core's row ([`RefusalMap::for_core`]).
fn walk_end_refusal(refusals: &dyn RefusalMap, route: u32, code: u32) -> ClientRefusal {
    match code {
        R_NOT_FOUND => super::port_admission::no_destination_refusal(),
        busbar_plugin_sdk::fail::refused::R_DENIED => ClientRefusal {
            status: 403,
            code,
            text: "the request was denied".into(),
        },
        _ => refusals.for_core(route, code),
    }
}

/// The refusal a walk that found no member ends with ([`exhausted`]'s code): the walk's own judgement, a local
/// quota, else no route.
fn walk_refusal(end: &WalkEnd, local_quota: bool) -> u32 {
    if local_quota {
        busbar_plugin_sdk::fail::refused::R_RATE_LIMITED
    } else {
        end.refusal.unwrap_or(R_NO_ROUTE)
    }
}

/// MEDIA-ANSWER-FIRST R5: the session answered its caller first and its walk served no member (a hook's veto, no
/// candidate, money or a member refused). It cannot be answered a refusal any more, so it ends in-session: its
/// bridges are closed (no more media flows), its plane is told why once (`P_ENDING`, answered with accounting
/// alone: [`Task::ending_after_answer`]), and the unit's outcome is the refusal (R6, `Ran::after_answer`),
/// beside the answer the client already has. Neither P_EXHAUSTED nor any refusal rendering is called.
/// The ending is core's generic one (END_BUDGET_EXHAUSTED for money, END_POLICY_BLOCKED otherwise: no ABI constant
/// of its own); what refused the walk (`cause`) is audited, one `media_session_walk_failed` row on the unit's books.
async fn end_after_answer<K: Calls + ?Sized>(
    task: &mut Task<'_, K>,
    ran: &mut Ran,
    drive: Seams<'_>,
    code: u32,
    cause: WalkFailed,
) -> Result<(), SessionError> {
    use busbar_plugin_sdk::plane::{AUDIT_APPLIED, END_BUDGET_EXHAUSTED, END_POLICY_BLOCKED};
    let route = drive.resolver.route();
    tracing::info!(
        audit = MEDIA_SESSION_WALK_FAILED,
        route,
        cause = cause.word(),
        code,
        "a walk after the response served no member"
    );
    drive.books.audit(&AuditRow {
        verdict: AUDIT_APPLIED,
        action: MEDIA_SESSION_WALK_FAILED.into(),
        resource: walk_failed_resource(route, cause).into(),
    });
    let reason = if code == busbar_plugin_sdk::fail::refused::R_BUDGET {
        END_BUDGET_EXHAUSTED
    } else {
        END_POLICY_BLOCKED
    };
    super::port_carrier::let_all_go(
        &mut task.held,
        drive.books,
        drive.resolver.route(),
        crate::media::unit::MediaEnd::of_core_end(reason),
    );
    if let Some(last) = task.ending_after_answer(reason, drive.effects)? {
        let mut answers = task.lend_answers();
        task.resolve(last, &mut answers, drive.resolver, drive.effects)
            .await?;
        absorb(ran, &mut None, answers.drain(..), drive.books);
        task.hand_back_answers(answers);
    }
    ran.after_answer = Some(super::timing::Reason::Refused(code));
    Ok(())
}

/// The `retry-after` field core adds to an exhausted session's response head.
const RETRY_AFTER: &[u8] = b"retry-after";

/// Adds `retry-after: <wait>` to the first head of `items` when it states none (any case).
pub(super) fn stamp_retry_after(items: &mut [ToClient], wait: Option<u32>) {
    let Some(wait) = wait else {
        return;
    };
    let Some(ToClient::Head { fields, .. }) = items
        .iter_mut()
        .find(|item| matches!(item, ToClient::Head { .. }))
    else {
        return;
    };
    if fields
        .iter()
        .any(|(name, _)| name.eq_ignore_ascii_case(RETRY_AFTER))
    {
        return;
    }
    fields.push(crate::cold::retry_after_field(RETRY_AFTER, wait));
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_serve_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/unbilled_tests.rs"]
mod unbilled_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/unit_reserve_driver_tests.rs"]
mod unit_reserve_driver_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/stated_audit_tests.rs"]
mod stated_audit_tests;
