// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The session side of the channel carrier (IF §8.6 CHANNEL, DETACH, WAKE_AT, EX_MSG, §12.13, §12.19; PLANE-DRIVER.md
//! slice 7's left list; PLANE-CARRIER). The carrier itself (spawn, framing, demux, generations) is
//! [`crate::channels::carrier`]; this is how a plane session uses it.
//!
//! * [`ExchangeUpstreams`] is the map from an exchange to the configured upstream it was sent to: the egress walk's
//!   pick ([`Mapped`] wraps the walk's [`Members`] and records every pick), or the member a FORWARD pinned with
//!   `W_UPSTREAM`. A CHANNEL intent attaches "the current target's upstream" (§8.6), so the [`UpstreamHost`] of a
//!   session asks this map.
//! * [`write_channels`] applies an answer's EX_MSG items to the channels (and media bridges) the session holds. A
//!   write that fails ends that channel: the plane gets `P_ERROR` on its exchange.
//! * [`CarrierSession::pump`] is the session loop that runs after the request and its walk: while the session holds
//!   a channel or a media bridge, has a WAKE_AT, or is DETACHed, it waits for the next event and delivers it to the
//!   plane as the IF says: a channel message `piece(FROM_UPSTREAM, exchange, P_TEXT|P_FIN)`, a channel or media
//!   session that ended `piece(FROM_CORE, exchange, P_ERROR)`, a signal `piece(FROM_CORE, 0, P_SIGNAL[|P_TEXT])`,
//!   the wake time `P_TIMER`, and a client that went away while detached `P_CLIENT_GONE`. It ends at FINISH, at the
//!   DETACH `ttl_s` (clamped to [`HELD_MAX`]), when a non-detached session's client goes away, or when nothing is left
//!   to wait for. A media bridge needs no data pump of its own here: the transport session lives as long as the
//!   bridge is held, and the pump is what holds it (the session no longer ends the moment its response is out).
//!
//! The IF names no bound for a session that holds a channel and is not detached; [`HELD_MAX`] bounds it too (design
//! note in PLANE-DRIVER.md).

use foldhash::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use busbar_plugin_sdk::fail::failed::F_UNAVAILABLE;
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::plane::{
    AUDIT_APPLIED, FROM_CORE, FROM_UPSTREAM, MSG_ASK, MSG_FLUSH, MSG_PACED, P_BODY, P_CLIENT_GONE,
    P_END, P_ERROR, P_FIN, P_HEAD, P_TEXT, P_TIMER, P_TRAILERS, SK_MEDIA,
};
use busbar_plugin_sdk::records::Reply;
use busbar_ports::codec::plane::encode_refusal;
use tokio::sync::mpsc;

use super::port_channels::{Channels, Held, UpstreamHost};
use super::port_intents::{Detach, Namespace, Resolver};
use super::port_money::AuditRow;
use super::port_serve::{absorb, Books, Ran};
use super::port_session::{
    hand_out, policy_end, screen_out, Answer, Calls, Effects, SessionError, Task, UpExchange,
    Violation,
};
use super::port_upstream::{
    head_piece, trailer_piece, Candidate, Chunk, Failure, Members, UpChunks, UpSend, Wants,
};
use crate::channels::signals::{Registered, SignalRegistry, Signalled};
use crate::channels::{ChannelMsg, UpstreamChannels};
use crate::media::unit::{closed_resource, media_bound, MediaEnd, MEDIA_SESSION_CLOSED};
use crate::upstreams::{UpstreamDef, Upstreams};

/// The longest a session is held for channels, a media bridge, a wake time or a signal: a DETACH's `ttl_s` is
/// clamped to it, and a session that is not detached is released at it.
const HELD_MAX: Duration = Duration::from_secs(3600);

/// MEDIA-ANSWER-FIRST R3: how long a session that answered its caller first (it holds an accepted rendezvous
/// exchange, its response ended, no FORWARD yet) has to state its FORWARD (or FINISH) before core ends it.
pub(super) const FORWARD_WINDOW: Duration = Duration::from_secs(15);

/// How many signals a detached session buffers (a full one drops, counted by the registry).
const SIGNAL_QUEUE: usize = 32;

/// A detached session's registrations: one per DETACH key, in the order the keys were named, all feeding the one
/// bounded queue `rx`. Dropping it unregisters every key.
struct Listening {
    keys: Vec<Registered>,
    tx: mpsc::Sender<Signalled>,
    rx: mpsc::Receiver<Signalled>,
}

impl Listening {
    fn new() -> Self {
        let (tx, rx) = mpsc::channel(SIGNAL_QUEUE);
        Self {
            keys: Vec::new(),
            tx,
            rx,
        }
    }
}

/// The exchange to configured-upstream map of one session.
pub struct ExchangeUpstreams {
    table: Arc<dyn Upstreams>,
    names: Mutex<Names>,
}

#[derive(Default)]
struct Names {
    by_exchange: HashMap<u32, Box<str>>,
    /// The current target: the pinned or last picked member.
    current: Option<Box<str>>,
}

impl ExchangeUpstreams {
    #[must_use]
    pub fn new(table: Arc<dyn Upstreams>) -> Self {
        Self {
            table,
            names: Mutex::new(Names::default()),
        }
    }

    fn names(&self) -> std::sync::MutexGuard<'_, Names> {
        self.names.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// The session's target is now `member` (the walk picked it, or a FORWARD pinned it).
    pub fn point(&self, member: &str) {
        self.names().current = Some(member.into());
    }

    /// A FORWARD that pins a member (`W_UPSTREAM`) names the target before any pick.
    pub fn point_wanted(&self, wants: &Wants) {
        if let Some(member) = &wants.upstream {
            self.point(member);
        }
    }

    /// `exchange` was sent to `member`.
    pub fn bind(&self, exchange: u32, member: &str) {
        self.names().by_exchange.insert(exchange, member.into());
    }

    /// The configured upstream `exchange` goes to: the one it was bound to, else the current target. `None` = no
    /// target yet, or a name the table does not know.
    #[must_use]
    pub fn of(&self, exchange: u32) -> Option<Arc<UpstreamDef>> {
        let name = {
            let names = self.names();
            names
                .by_exchange
                .get(&exchange)
                .or(names.current.as_ref())
                .cloned()?
        };
        self.table.get(&name)
    }
}

/// A [`Members`] that records every pick in an [`ExchangeUpstreams`] (exchange 0 goes to the picked member).
pub struct Mapped<'a, M: Members + ?Sized> {
    inner: &'a mut M,
    map: &'a ExchangeUpstreams,
}

impl<'a, M: Members + ?Sized> Mapped<'a, M> {
    #[must_use]
    pub fn new(inner: &'a mut M, map: &'a ExchangeUpstreams) -> Self {
        Self { inner, map }
    }
}

impl<M: Members + ?Sized> Members for Mapped<'_, M> {
    fn hook_remaining(&self) -> Option<usize> {
        self.inner.hook_remaining()
    }
    fn hook_failure(&self) -> Option<&str> {
        self.inner.hook_failure()
    }

    async fn next(&mut self, wants: &Wants) -> Option<Candidate> {
        let picked = self.inner.next(wants).await?;
        self.map.point(&picked.upstream);
        self.map.bind(0, &picked.upstream);
        Some(picked)
    }

    fn declined(&mut self, member: &Candidate) {
        self.inner.declined(member);
    }

    fn failed(&mut self, member: &Candidate, failure: &Failure) {
        self.inner.failed(member, failure);
    }

    fn failed_stating(&mut self, member: &Candidate, failure: &Failure, reason: &str) {
        self.inner.failed_stating(member, failure, reason);
    }

    fn classified(&mut self, member: &Candidate, failure: &Failure, reason: &str) {
        self.inner.classified(member, failure, reason);
    }

    fn served(&mut self, member: &Candidate) {
        self.inner.served(member);
    }

    fn answered_session(&mut self, member: &Candidate) {
        self.inner.answered_session(member);
    }

    fn retry_after(&self) -> Option<u32> {
        self.inner.retry_after()
    }

    fn unsent(&self) -> Option<u32> {
        self.inner.unsent()
    }

    fn refusal(&self) -> Option<u32> {
        self.inner.refusal()
    }

    fn connect_required(&self) -> Option<Box<str>> {
        self.inner.connect_required()
    }

    fn challenge_url(&self) -> Option<Box<str>> {
        self.inner.challenge_url()
    }

    async fn challenged(&mut self, member: &Candidate, challenge: &str) {
        self.inner.challenged(member, challenge).await;
    }

    fn caller_carrier(&self) -> Option<Box<str>> {
        self.inner.caller_carrier()
    }
}

/// What a plane instance's sessions need of the carrier: its channels, the configured upstreams, the signal registry
/// DETACH registers in, and the node's monotonic clock (the one WAKE_AT is on).
pub struct PortCarrier {
    channels: Arc<dyn UpstreamChannels>,
    upstreams: Arc<dyn Upstreams>,
    registry: Arc<SignalRegistry>,
    who: Namespace,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

impl PortCarrier {
    #[must_use]
    pub fn new(
        channels: Arc<dyn UpstreamChannels>,
        upstreams: Arc<dyn Upstreams>,
        registry: Arc<SignalRegistry>,
        who: Namespace,
        clock: Arc<dyn Fn() -> u64 + Send + Sync>,
    ) -> Self {
        Self {
            channels,
            upstreams,
            registry,
            who,
            clock,
        }
    }

    /// One request's carrier: its own exchange map and the host its CHANNEL intents attach through.
    #[must_use]
    pub fn session(&self) -> CarrierSession {
        self.session_with_budget(None)
    }

    pub fn session_with_budget(
        &self,
        budget: Option<crate::channels::budget::UnitBudget>,
    ) -> CarrierSession {
        let map = Arc::new(ExchangeUpstreams::new(Arc::clone(&self.upstreams)));
        let of = Arc::clone(&map);
        let host = UpstreamHost::new(
            Arc::clone(&self.channels),
            self.who.clone(),
            Box::new(move |exchange| of.of(exchange)),
        )
        .with_budget(budget);
        CarrierSession {
            host,
            map,
            registry: Arc::clone(&self.registry),
            instance: self.who.instance,
            clock: Arc::clone(&self.clock),
        }
    }
}

/// One session's side of the carrier.
pub struct CarrierSession {
    /// The host of the session's CHANNEL intents.
    pub host: UpstreamHost,
    pub map: Arc<ExchangeUpstreams>,
    registry: Arc<SignalRegistry>,
    instance: u64,
    clock: Arc<dyn Fn() -> u64 + Send + Sync>,
}

/// What a held session woke for.
enum Event {
    Channel(u32, Option<ChannelMsg>),
    Signal(Option<Signalled>),
    Timer,
    Expired,
}

/// The walk's carrier and the member it served, lent to the session it leaves held: an upstream exchange its plane
/// opens after the walk (UP_NEW in a delivery's answer) is sent to that member through [`UpSend::follow`], one at a
/// time, and its reply is delivered as `piece(FROM_UPSTREAM, exchange, P_HEAD | P_BODY | P_TRAILERS | P_END)`, as
/// the walk delivers a further exchange's. Kind-generic: any plane whose upstream answers on a held reply (a
/// channel) what the plane sends it on separate requests uses it; a session lent none (no walk, a selected
/// attempt) answers every such exchange `P_ERROR`.
pub struct Follow<'a, S: UpSend> {
    pub send: &'a mut S,
    pub member: &'a Candidate,
}

/// The REFUSAL a plane reads on a further exchange a held session could not send or whose reply was cut.
fn not_sent(text: &str) -> Reply {
    let mut reply = Reply::new();
    let put = encode_refusal(&mut reply, 502, F_UNAVAILABLE, text);
    debug_assert!(put.is_ok(), "a REFUSAL fits a Reply");
    reply
}

/// Whether core already ended the session (`core_ending`: a revocation or a drain; level), asked without waiting.
fn core_ended(effects: &dyn Effects) -> bool {
    futures::FutureExt::now_or_never(super::port_session::core_ending(effects)).is_some()
}

/// The REFUSAL a plane reads on an exchange whose channel or media session is gone.
fn unavailable() -> Reply {
    let mut reply = Reply::new();
    let put = encode_refusal(&mut reply, 502, F_UNAVAILABLE, "the channel is unavailable");
    debug_assert!(put.is_ok(), "a REFUSAL fits a Reply");
    reply
}

/// Whether an EX_MSG with `flags` on `stream` may go to what its exchange holds (`held`): MSG_FLUSH and MSG_PACED
/// only to a held rendezvous on a stream whose head stated SK_MEDIA, MSG_ASK never to a rendezvous.
fn carried(held: Option<&dyn super::port_channels::Held>, stream: u64, flags: u32) -> bool {
    if held.is_some_and(|held| held.read_only()) {
        return false;
    }
    let rendezvous = held.filter(|held| held.rendezvous());
    if flags & (MSG_FLUSH | MSG_PACED) != 0
        && rendezvous.and_then(|held| held.stream_kind(stream)) != Some(SK_MEDIA)
    {
        return false;
    }
    flags & MSG_ASK == 0 || rendezvous.is_none()
}

/// A media session's end, as a unit of its route ([`crate::media::unit`]): its leg is closed and the bridge let
/// go, then the end is audited on the unit's books (`media_session_closed`: route, reason, whole seconds; never
/// any description). What `held` holds that is no media session (a channel) is only let go.
#[cold]
fn media_closed(mut held: Box<dyn Held>, books: &dyn Books, route: u32, end: MediaEnd) {
    let Some(opened) = held.media_opened() else {
        return;
    };
    held.close_now();
    drop(held);
    #[cfg_attr(
        not(test),
        expect(
            clippy::disallowed_methods,
            reason = "cold: one clock read per media session end, for its audited duration"
        )
    )]
    let lasted = opened.elapsed();
    tracing::info!(
        audit = MEDIA_SESSION_CLOSED,
        route,
        reason = end.word(),
        duration_s = lasted.as_secs(),
        "a media session closed"
    );
    books.audit(&AuditRow {
        verdict: AUDIT_APPLIED,
        action: MEDIA_SESSION_CLOSED.into(),
        resource: closed_resource(route, end, lasted).into(),
    });
}

/// Closes every media session `held` holds ([`media_closed`], each with `end`); its channels stay held.
fn let_media_go(held: &mut Channels, books: &dyn Books, route: u32, end: MediaEnd) {
    loop {
        let next = held
            .iter()
            .find(|(_, holder)| holder.media_opened().is_some())
            .map(|(exchange, _)| *exchange);
        let Some(exchange) = next else {
            return;
        };
        if let Some(gone) = held.remove(&exchange) {
            media_closed(gone, books, route, end);
        }
    }
}

/// Lets go of everything `held` holds: its media sessions first, each closed and audited with `end`, so no more
/// media flows, then its channels.
pub(super) fn let_all_go(held: &mut Channels, books: &dyn Books, route: u32, end: MediaEnd) {
    let_media_go(held, books, route, end);
    held.clear();
}

/// Applies the EX_MSG items of `answers` to the channels the session holds, in answer order. An exchange that holds
/// nothing is dropped (debug); a write that fails ends that channel and the plane is told (`P_ERROR` on its exchange);
/// the answers to those pieces are appended to `answers`, after the ones written (their own EX_MSG items are not
/// written here). Returns how many answers were written: `answers[..n]` are the ones given, the rest provoked.
/// A media session whose write fails is closed through its unit's end path ([`media_closed`], audited
/// `media_session_closed` with `failed` on `books`) before the plane is told.
///
/// # Errors
/// The plane failed or broke a once rule answering a `P_ERROR`.
pub(super) async fn write_channels<K: Calls + ?Sized>(
    task: &mut Task<'_, K>,
    answers: &mut Vec<Answer>,
    resolver: &Resolver<'_>,
    effects: &dyn Effects,
    books: &dyn Books,
) -> Result<usize, SessionError> {
    let written = answers.len();
    for at in 0..written {
        for item in 0..answers[at].ex_msgs.len() {
            let message = &answers[at].ex_msgs[item];
            let exchange = message.exchange;
            // MEDIA-ANSWER-FIRST R2: until a walk of the session admitted a member, nothing goes toward an
            // accepted rendezvous exchange: the window carries no content either way.
            if task.inert(exchange) {
                return Err(SessionError::Violation(Violation::BadRecords));
            }
            // D-MEDIA-GENERIC-PATH: a flush or a paced frame names a media stream of a rendezvous exchange (one
            // whose core-written head stated SK_MEDIA); anywhere else (a channel, nothing held, a stream with no
            // head or a channel stream of a rendezvous) it is the plane's FAULT. An ask is a channel's only.
            if !carried(
                task.held.get(&exchange).map(|held| &**held),
                message.stream,
                message.flags,
            ) {
                return Err(SessionError::Violation(Violation::BadRecords));
            }
            let sent = task
                .carry_channel(exchange, &message.bytes, message.stream, message.flags)
                .await;
            match sent {
                Ok(true) => {}
                Ok(false) => {
                    tracing::debug!(
                        exchange,
                        "an EX_MSG named an exchange that holds no channel"
                    );
                }
                Err(denied) => {
                    tracing::warn!(?denied, exchange, "a channel write failed");
                    // A media session ends through its unit's end path: its leg closed, its end audited.
                    if let Some(ended) = task.held.remove(&exchange) {
                        media_closed(ended, books, resolver.route(), MediaEnd::Failed);
                    }
                    let piece = task.piece(
                        FROM_CORE,
                        exchange,
                        P_ERROR,
                        unavailable().as_bytes(),
                        effects,
                    )?;
                    task.resolve(piece, answers, resolver, effects).await?;
                }
            }
        }
    }
    Ok(written)
}

impl CarrierSession {
    pub(crate) fn with_admission(
        mut self,
        pending: Option<Arc<super::port_admission::Pending>>,
    ) -> Self {
        self.host = self.host.with_admission(pending);
        self
    }
    /// Registers every key of `detach` that `listening` does not hold yet, all feeding its one queue: a
    /// session that DETACHed again (in a later answer) is reached under each key it named.
    fn register(
        &self,
        detach: &Detach,
        subject: Option<[u8; 32]>,
        listening: &mut Listening,
    ) -> Result<(), SessionError> {
        let authority = self.host.command().map_err(|_| SessionError::NotDriven)?;
        for key in detach.keys.iter().skip(listening.keys.len()) {
            let tx = listening.tx.clone();
            let registered = match &authority {
                Some(authority) => self
                    .registry
                    .register_command(self.instance, authority, key, tx)
                    .map_err(|_| SessionError::NotDriven)?,
                None => self.registry.register(self.instance, key, subject, tx),
            };
            listening.keys.push(registered);
        }
        Ok(())
    }

    /// The next event of a held session, awaited on the session's task.
    async fn wait(
        &self,
        held: &mut Channels,
        signals: Option<&mut mpsc::Receiver<Signalled>>,
        wake_at: Option<u64>,
        expires: Instant,
    ) -> Event {
        let now = (self.clock)();
        {
            let channels = async {
                if held.is_empty() {
                    return std::future::pending::<Event>().await;
                }
                let futures = held.iter_mut().map(|(exchange, channel)| {
                    let exchange = *exchange;
                    let waiting: BoxFut<'_, (u32, Option<ChannelMsg>)> =
                        Box::pin(async move { (exchange, channel.recv().await) });
                    waiting
                });
                let ((exchange, message), _, _) = futures::future::select_all(futures).await;
                Event::Channel(exchange, message)
            };
            let signal = async {
                match signals {
                    Some(rx) => Event::Signal(rx.recv().await),
                    None => std::future::pending::<Event>().await,
                }
            };
            let timer = async {
                match wake_at {
                    Some(at) => {
                        tokio::time::sleep(Duration::from_nanos(at.saturating_sub(now))).await;
                        Event::Timer
                    }
                    None => std::future::pending::<Event>().await,
                }
            };
            let expiry = async {
                tokio::time::sleep_until(tokio::time::Instant::from_std(expires)).await;
                Event::Expired
            };
            tokio::select! {
                event = channels => event,
                event = signal => event,
                event = timer => event,
                event = expiry => event,
            }
        }
    }

    /// Resolves one delivery's answer and takes what it and the answers it provoked hand the client. Returns the
    /// upstream exchanges they opened (UP_NEW), in the order they began, for [`Self::carry`].
    async fn apply<K: Calls + ?Sized>(
        task: &mut Task<'_, K>,
        answer: Answer,
        ran: &mut Ran,
        resolver: &Resolver<'_>,
        effects: &dyn Effects,
        books: &dyn Books,
    ) -> Result<Vec<UpExchange>, SessionError> {
        let mut answers = task.lend_answers();
        task.resolve(answer, &mut answers, resolver, effects)
            .await?;
        write_channels(task, &mut answers, resolver, effects, books).await?;
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "once per plane delivery: the Vec moves the UpExchanges the resolved answers already own (one per UP_NEW record, each of a plane answer held under the plane instance's per-call max_out (plugin-loader/src/chains.rs Registry::max_out_of: D_MAX_OUT clamped at Ceilings::max_out_plane = limits.request_body_max_bytes, default DEFAULT_REQUEST_BODY_MAX_BYTES 32 MiB, at most REQUEST_BODY_MAX_BYTES_CEIL 1 GiB, busbar-kernel/src/config/limits.rs; refused past it on every grow, busbar-plugin-sdk/src/host_side/out_bufs.rs HostOut::room); the answers chained at most MAX_ROUNDS 64 rounds, port_intents.rs), so it is at most proportional to the held answers; the count is bounded by bytes only (SECURITY-OWED: per-call row-count cap, PT2); the Vec is what carry walks"
            )
        )]
        let opened: Vec<UpExchange> = answers
            .iter_mut()
            .flat_map(|answer| answer.exchanges.drain(..))
            .collect();
        let mut forward = None;
        absorb(ran, &mut forward, answers.drain(..), books);
        task.hand_back_answers(answers);
        // Answer first: the one FORWARD a held media session states after its client response is complete
        // (`Task::answered_first`) goes back to the session, which walks it ([`Ran`]'s late forward). Any other
        // FORWARD a held session's answer carries is not walked here, as before.
        if task.answered_first() && ran.late_forward.is_none() {
            ran.late_forward = forward;
        }
        Ok(opened)
    }

    /// Sends the exchanges a delivery opened (`opened`), and every one their replies' answers open after them,
    /// one at a time to the member `follow` names, delivering each reply to the plane as it arrives (the same
    /// piece tags as the walk's further exchanges). Only one is ever in flight: the next goes out once the reply in
    /// hand has ended (the far end continues from a completed reply, `UpSend::follow`). A session lent no member
    /// tells the plane `P_ERROR` on the exchange; so does one whose exchange could not be sent, or whose reply was cut.
    ///
    /// `cut` is the held session's cut as the hold loop read it, once per hold loop (no second read). Every wait on
    /// a far end here (a datagram leg's dial, a follow, a reply's next piece) is raced, biased, against core's end
    /// of the session (`core_ending`, a revocation or a drain) and against the cut (core ended the request: a fired
    /// cut is always core's, every held session's, media-owned or not). When either fires the
    /// wait in hand is dropped, nothing more is sent, and carry returns: both are level, so the hold loop's next
    /// pass ends the session once, through its own core-end arm (`ending_with_drain`) or cut arm.
    async fn carry<K: Calls + ?Sized, S: UpSend>(
        task: &mut Task<'_, K>,
        ran: &mut Ran,
        resolver: &Resolver<'_>,
        effects: &dyn Effects,
        books: &dyn Books,
        follow: &mut Option<Follow<'_, S>>,
        opened: Vec<UpExchange>,
        cut: Option<&tokio_util::sync::CancellationToken>,
    ) -> Result<(), SessionError> {
        let mut queue: std::collections::VecDeque<UpExchange> = opened.into();
        while let Some(exchange) = queue.pop_front() {
            // SECURITY-MONEY: a unit its money cut sends nothing more; the pump ends it `R_BUDGET` next (as a walk
            // stops reading once cut, `within_budget`). Every exchange sent is a dial of the unit and is admitted by the
            // far end as a further exchange on the served member (`UpSend::follow`), budgets and limits included.
            // ADMITTED-UNIT c5: nor does a held session core already ended (revoked, drained) or cut: its hold loop
            // ends it.
            if ran.finished
                || effects.budget_cut()
                || cut.is_some_and(tokio_util::sync::CancellationToken::is_cancelled)
                || core_ended(effects)
            {
                return Ok(());
            }
            let id = exchange.id;
            // An UP_CUT names no exchange in flight here (each reply was read to its end): nothing to send.
            if exchange.cut && exchange.method.is_none() {
                continue;
            }
            // A datagram leg (UP_NEW on CARRIER_DATAGRAM, §12.13) is dialled through the media rendezvous and its
            // bridge held under the exchange; it is never sent to a member.
            // ADMITTED-UNIT c5: its dial is raced against core's end and the held session's cut (`dial_leg`); a dial
            // dropped at either holds nothing under the exchange, and the hold loop ends the session.
            if super::port_upstream::datagram_leg(&exchange) {
                let dial = super::port_upstream::dial_leg(task, &exchange, cut, resolver, effects);
                let dialled = tokio::select! {
                    biased;
                    _ = super::port_session::core_ending(effects) => return Ok(()),
                    dialled = dial => dialled,
                };
                let answer = match dialled {
                    Err(SessionError::Cut) => return Ok(()),
                    answer => answer?,
                };
                queue.extend(Self::apply(task, answer, ran, resolver, effects, books).await?);
                continue;
            }
            let lent = follow.as_mut().filter(|_| id != 0 && !exchange.cut);
            let Some(lent) = lent else {
                tracing::debug!(
                    exchange = id,
                    "a held session opened an upstream exchange with no member to send it to"
                );
                let refused = not_sent("no upstream exchange can be sent from this session");
                let answer = task.piece(FROM_UPSTREAM, id, P_ERROR, refused.as_bytes(), effects)?;
                queue.extend(Self::apply(task, answer, ran, resolver, effects, books).await?);
                continue;
            };
            effects.dialled();
            resolver.reached();
            // ADMITTED-UNIT c5 (2A-sec 07:17: a revoked or drained call ends at once): a far end that holds the
            // follow is let go at core's end or the held session's cut, not at the carrier's own timeout.
            let sent = tokio::select! {
                biased;
                () = super::port_upstream::cut_fired(cut) => return Ok(()),
                _ = super::port_session::core_ending(effects) => return Ok(()),
                sent = lent.send.follow(lent.member, exchange) => sent,
            };
            let Ok(mut reply) = sent else {
                tracing::warn!(
                    exchange = id,
                    "a held session's upstream exchange was not sent"
                );
                let refused = not_sent("the upstream exchange could not be sent");
                let answer = task.piece(FROM_UPSTREAM, id, P_ERROR, refused.as_bytes(), effects)?;
                queue.extend(Self::apply(task, answer, ran, resolver, effects, books).await?);
                continue;
            };
            let head = head_piece(reply.status, &reply.headers)?;
            let answer = task.piece(FROM_UPSTREAM, id, P_HEAD, head.as_bytes(), effects)?;
            queue.extend(Self::apply(task, answer, ran, resolver, effects, books).await?);
            loop {
                if ran.finished || effects.budget_cut() {
                    reply.rest.close(false).await;
                    return Ok(());
                }
                // The piece is lent from whichever owns it: the reply's own body, or the record built for it.
                let body: Vec<u8>;
                let record;
                // ADMITTED-UNIT c5: a far end that holds its reply's body is let go at core's end or the cut: the reply
                // in hand is dropped (as the walk's read drops it at its cut), never read to its end.
                let next = tokio::select! {
                    biased;
                    () = super::port_upstream::cut_fired(cut) => return Ok(()),
                    _ = super::port_session::core_ending(effects) => return Ok(()),
                    next = reply.rest.next() => next,
                };
                let (flags, bytes): (_, &[u8]) = match next {
                    Ok(Some(Chunk::Body(bytes))) if bytes.is_empty() => continue,
                    Ok(Some(Chunk::Body(bytes))) => {
                        body = bytes;
                        (P_BODY, &body[..])
                    }
                    Ok(Some(Chunk::Trailers(block))) => {
                        record = trailer_piece(&block)?;
                        (P_TRAILERS, record.as_bytes())
                    }
                    Ok(None) => (P_END, &[][..]),
                    Err(_) => {
                        record = not_sent("the upstream failed before its reply ended");
                        (P_ERROR, record.as_bytes())
                    }
                };
                let answer = task.piece(FROM_UPSTREAM, id, flags, bytes, effects)?;
                queue.extend(Self::apply(task, answer, ran, resolver, effects, books).await?);
                effects.observed_usage(task.usage());
                if flags & (P_END | P_ERROR) != 0 {
                    break;
                }
            }
        }
        Ok(())
    }

    /// The last items its plane wrote for the reason core ends a held session (`P_ENDING`): on a unit whose
    /// selection holds an output gate they go out only once its gates allowed them, else they are dropped
    /// (OUTPUT-GATE-SESSIONS, fail closed).
    async fn write_last(ran: &mut Ran, effects: &dyn Effects) {
        let from = ran.output.counted.min(ran.client.len());
        let new = ran.client.get(from..).unwrap_or_default();
        if screen_out(effects, &mut ran.output, new).await.is_err() {
            ran.client.truncate(from);
        }
        hand_out(effects, &mut ran.client).await;
    }

    /// The session loop of a held session (see the module docs), on the session's own thread of work, lent no member:
    /// an upstream exchange its plane opens is answered `P_ERROR` ([`Self::pump_with`]).
    ///
    /// # Errors
    /// The plane refused, failed or faulted, or broke a once rule, answering a delivery.
    pub async fn pump<K: Calls + ?Sized>(
        &self,
        task: &mut Task<'_, K>,
        ran: &mut Ran,
        resolver: &Resolver<'_>,
        effects: &dyn Effects,
        books: &dyn Books,
    ) -> Result<(), SessionError> {
        self.pump_with::<K, super::port_serve::NoWalk>(task, ran, resolver, effects, books, None)
            .await
    }

    /// [`Self::pump`] with the walk's carrier and served member lent ([`Follow`]): the upstream exchanges the
    /// plane opens while the session is held go to that member, one at a time ([`Self::carry`]).
    ///
    /// A media session is a unit of its route ([`crate::media::unit`]): while the session holds a bridge its unit
    /// stays in flight (its `concurrent` slot and holds are freed only when the session's end settles it) and is
    /// live for its money, and the held session ends at the plane's session ceiling (D_SESSION_CEILING_S) or
    /// [`HELD_MAX`], whichever comes first. However the held session ends, every bridge it still holds is closed
    /// here, its end audited with why, before the session's end settles the unit.
    ///
    /// # Errors
    /// The plane refused, failed or faulted, or broke a once rule, answering a delivery.
    pub async fn pump_with<K: Calls + ?Sized, S: UpSend>(
        &self,
        task: &mut Task<'_, K>,
        ran: &mut Ran,
        resolver: &Resolver<'_>,
        effects: &dyn Effects,
        books: &dyn Books,
        follow: Option<Follow<'_, S>>,
    ) -> Result<(), SessionError> {
        let pumped = self
            .pump_held(task, ran, resolver, effects, books, follow)
            .await;
        // Answer first: the hold pauses for the walk of its late FORWARD (`port_serve`); its bridges stay held.
        if ran.late_forward.is_some() && matches!(pumped, Ok(None)) {
            return Ok(());
        }
        let end = match &pumped {
            Ok(Some(why)) => *why,
            Ok(None) => MediaEnd::Ended,
            Err(_) => MediaEnd::Failed,
        };
        let_media_go(&mut task.held, books, resolver.route(), end);
        pumped.map(|_| ())
    }

    /// The held session's loop ([`Self::pump_with`]). It answers the cause it ended a media session for when that
    /// is its own (the client went away); every other cause closes its bridges where it is decided.
    async fn pump_held<K: Calls + ?Sized, S: UpSend>(
        &self,
        task: &mut Task<'_, K>,
        ran: &mut Ran,
        resolver: &Resolver<'_>,
        effects: &dyn Effects,
        books: &dyn Books,
        mut follow: Option<Follow<'_, S>>,
    ) -> Result<Option<MediaEnd>, SessionError> {
        if task.held.is_empty() && ran.wake_at.is_none() && ran.detach.is_none() {
            return Ok(None);
        }
        // The hold is committed: the session outlives its request (a channel, a media bridge, a wake time or a
        // DETACH), so its unit is a live session's from here and every later running checkpoint is judged as
        // one's: the checkpoint that dries a hard budget limit cuts it (SESSION-BUDGET-CUT), where a request
        // unit would finish. The usage already stated was judged as a request unit's: it is judged again now,
        // so a budget the request already dried cuts the hold before its first wait.
        // Answer first: a hold that resumes after the walk of its late FORWARD is the same hold, committed once,
        // with the bound it began with.
        let started = match ran.held_since {
            Some(started) => started,
            None => {
                effects.session_live();
                let started = super::timing::traced_now();
                ran.held_since = Some(started);
                started
            }
        };
        effects.observed_usage(task.usage());
        let route = resolver.route();
        let mut signals: Option<Listening> = None;
        let mut registered = false;
        let mut expires = started + HELD_MAX;
        // MEDIA-ANSWER-FIRST R3: a session holding an accepted rendezvous exchange whose response has ended and
        // that has not forwarded states its FORWARD (or FINISH) within FORWARD_WINDOW, else core ends it.
        let mut window: Option<Instant> = None;
        // What `expires` is: the cause a media session the held session holds at that bound ends with.
        let mut bound = MediaEnd::HeldMax;
        let mut gone = false;
        // The held session's cut (`ClientSink::cut`), read once per hold loop: raced by each pass's wait and by
        // [`Self::carry`], for every held session.
        let cut = effects.client().and_then(|sink| sink.cut());
        // The held session is bounded by the plane's ceiling for the first media session it holds.
        let mut ceiled = false;
        loop {
            if ran.finished {
                return Ok(None);
            }
            // A media session is a unit of its route: its unit was marked live where the hold committed (above,
            // every hold kind, once). The first media session it holds bounds the held session by the plane's
            // ceiling (a later one opened later, so its bound is never the nearer).
            if !ceiled {
                if let Some(opened) = task
                    .held
                    .values()
                    .filter_map(|held| held.media_opened())
                    .min()
                {
                    ceiled = true;
                    let (at, cause) =
                        media_bound(opened, task.session_ceiling_secs(), started, HELD_MAX);
                    if at < expires {
                        expires = at;
                        bound = cause;
                    }
                }
            }
            // Answer first: a delivery's answers stated the session's late FORWARD; the session walks it
            // (`port_serve`) and then holds again.
            if ran.late_forward.is_some() {
                return Ok(None);
            }
            // The report that crossed the ceiling can precede the first wait. An idle
            // provider need never send another frame to wake this session.
            if effects.budget_cut() {
                let_all_go(&mut task.held, books, route, MediaEnd::Budget);
                if let Some(last) =
                    task.ending(busbar_plugin_sdk::plane::END_BUDGET_EXHAUSTED, effects)
                {
                    Self::apply(task, last, ran, resolver, effects, books).await?;
                    Self::write_last(ran, effects).await;
                }
                return Err(SessionError::CoreRefused(
                    busbar_plugin_sdk::fail::refused::R_BUDGET,
                ));
            }
            if let (false, Some(detach)) = (registered, ran.detach.as_ref()) {
                registered = true;
                let ttl = Duration::from_secs(detach.ttl_s);
                let at = started + ttl.min(HELD_MAX);
                if at < expires {
                    expires = at;
                    bound = if ttl < HELD_MAX {
                        MediaEnd::Deadline
                    } else {
                        MediaEnd::HeldMax
                    };
                }
                signals = Some(Listening::new());
            }
            // Every key the session's DETACHes named so far, including those of a later answer.
            if let (Some(detach), Some(listening)) = (ran.detach.as_ref(), signals.as_mut()) {
                if listening.keys.len() < detach.keys.len() {
                    self.register(detach, resolver.subject(), listening)?;
                }
            }
            if task.held.is_empty() && ran.wake_at.is_none() && signals.is_none() {
                return Ok(None);
            }
            if window.is_none()
                && !task.forwarded()
                && task.response_ended()
                && task.holds_accepted()
            {
                window = Some(super::timing::traced_now() + FORWARD_WINDOW);
            }
            let deadline = window.map_or(expires, |at| at.min(expires));
            // MEDIA-OWNED: a call whose life is its media session's outlives its
            // connection and its deadline, so its request's cut is waited on here: a cancel core decides
            // (a revocation, a drain, a reset, its owner's retirement, a failed delivery) closes its media
            // sessions at once rather than at its next piece. ADMITTED-UNIT c5: so for every held session (a
            // fired cut is always core's: a connection that ended never cuts an answered stream); the token is
            // read once per hold loop (`cut`, above).
            let event = tokio::select! {
                biased;
                ending = super::port_session::core_ending(effects) => {
                    // Core ends the request (revoked, draining, a deadline): its media sessions close first.
                    let_all_go(&mut task.held, books, route, MediaEnd::of_core_end(ending.reason));
                    if let Some(last) = task.ending_with_drain(ending.reason, ending.remaining, effects) {
                        Self::apply(task, last, ran, resolver, effects, books).await?;
                        Self::write_last(ran, effects).await;
                    }
                    return Ok(None);
                }
                () = super::port_upstream::cut_fired(cut.as_ref()) => {
                    return Ok(Some(MediaEnd::ClientGone));
                }
                event = self.wait(
                    &mut task.held,
                    signals.as_mut().map(|listening| &mut listening.rx),
                    ran.wake_at,
                    deadline,
                ) => event,
            };
            let answer = match event {
                Event::Expired => {
                    // MEDIA-ANSWER-FIRST R3: no FORWARD within the window after the response: core ends the
                    // session itself, its bridges closed, the plane told why once; nothing was walked, nothing
                    // is billed, and the outcome is the unit's.
                    if window.is_some_and(|at| at <= expires) {
                        let_all_go(&mut task.held, books, route, MediaEnd::Deadline);
                        if let Some(last) = task
                            .ending_after_answer(busbar_plugin_sdk::plane::END_DEADLINE, effects)?
                        {
                            Self::apply(task, last, ran, resolver, effects, books).await?;
                        }
                        ran.after_answer = Some(super::timing::Reason::Failed(
                            busbar_plugin_sdk::fail::failed::F_TIMEOUT,
                        ));
                        return Ok(None);
                    }
                    // The held session reached its bound (the plane's session ceiling, its DETACH ttl, or
                    // HELD_MAX): core ends it. Its media sessions close first (each leg closed, audited with
                    // the bound's cause), then the last messages its plane writes for the reason (D_ENDING,
                    // P_ENDING) go out.
                    let_media_go(&mut task.held, books, route, bound);
                    if let Some(last) = task.ending(busbar_plugin_sdk::plane::END_DEADLINE, effects)
                    {
                        Self::apply(task, last, ran, resolver, effects, books).await?;
                        Self::write_last(ran, effects).await;
                    }
                    return Ok(None);
                }
                Event::Channel(exchange, Some(ChannelMsg::Message(bytes))) => {
                    task.piece(FROM_UPSTREAM, exchange, P_TEXT | P_FIN, &bytes, effects)?
                }
                // A rendezvous leg's piece, from the side its holder states. On exchange 0 only a dialled leg's
                // (FROM_UPSTREAM): the attempt's exchange 0 IS the datagram leg core dialled (§12.13,
                // `port_upstream`), so its pieces are its far end's, never the walk's reply (`Task::piece`). A
                // caller's leg (FROM_CLIENT) is never delivered on exchange 0, the client request's: a holder
                // there is let go as one that ended.
                Event::Channel(exchange, Some(ChannelMsg::Piece { from, flags, bytes }))
                    if exchange != 0 || from == FROM_UPSTREAM =>
                {
                    // MEDIA-ANSWER-FIRST R2, the inert window: until a walk admitted a member, only the
                    // core-written stream heads of an accepted rendezvous exchange reach the plane; the
                    // caller's payloads are dropped and counted.
                    if task.inert(exchange) && from != FROM_CORE && flags & P_HEAD == 0 {
                        ran.inert_dropped += 1;
                        tracing::debug!(
                            exchange,
                            dropped = ran.inert_dropped,
                            "a caller piece in the inert window was not delivered"
                        );
                        continue;
                    }
                    if from == FROM_CORE && flags & P_ERROR != 0 {
                        task.held.remove(&exchange);
                    }
                    task.piece(from, exchange, flags, &bytes, effects)?
                }
                Event::Channel(exchange, _) => {
                    // A channel's generation ended, or a media session closed itself (its far end went away,
                    // or its transport ended it): a media session's end is audited.
                    if let Some(ended) = task.held.remove(&exchange) {
                        media_closed(ended, books, route, MediaEnd::Closed);
                    }
                    task.piece(
                        FROM_CORE,
                        exchange,
                        P_ERROR,
                        unavailable().as_bytes(),
                        effects,
                    )?
                }
                Event::Signal(Some(signalled)) => {
                    task.piece(FROM_CORE, 0, signalled.flags, &signalled.bytes, effects)?
                }
                Event::Signal(None) => {
                    signals = None;
                    continue;
                }
                Event::Timer => {
                    ran.wake_at = None;
                    task.piece(FROM_CORE, 0, P_TIMER, &[], effects)?
                }
            };
            let opened = Self::apply(task, answer, ran, resolver, effects, books).await?;
            // The upstream exchanges the delivery opened go out now, one at a time, each reply delivered as it comes.
            // ADMITTED-UNIT c5: raced against core's end and the hold loop's one cut (no second read).
            Self::carry(
                task,
                ran,
                resolver,
                effects,
                books,
                &mut follow,
                opened,
                cut.as_ref(),
            )
            .await?;
            effects.observed_usage(task.usage());
            // OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md sections 3, 4): on a unit whose selection holds an output
            // gate a delivery's items go out only once its gates allowed what the plane stated of them.
            // Refused (or stated not at all): they never reach the client and the held session ends with the
            // refusal, policy blocked (OUTPUT-GATE-SESSIONS): its channels and media bridges are let go first,
            // so no more media flows, then its plane is told why and only its allowed last items are written.
            let from = ran.output.counted.min(ran.client.len());
            let new = ran.client.get(from..).unwrap_or_default();
            if let Err(refused) = screen_out(effects, &mut ran.output, new).await {
                ran.client.truncate(from);
                let_all_go(&mut task.held, books, route, MediaEnd::Policy);
                let mut last = policy_end(task, &mut ran.output, effects).await;
                hand_out(effects, &mut last).await;
                return Err(refused);
            }
            let handed = hand_out(effects, &mut ran.client).await;
            ran.output.handed(&ran.client);
            if !handed {
                if ran.detach.is_none() {
                    return Ok(Some(MediaEnd::ClientGone));
                }
                if !gone {
                    gone = true;
                    let answer = task.piece(FROM_CORE, 0, P_CLIENT_GONE, &[], effects)?;
                    Self::apply(task, answer, ran, resolver, effects, books).await?;
                }
            }
        }
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_carrier_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/media_unit_tests.rs"]
mod media_unit_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
mod limit_bounds {
    use super::*;

    #[test]
    fn held_max_fires_at_its_published_value() {
        assert_eq!(HELD_MAX, Duration::from_secs(3600));
        let started = super::super::timing::traced_now();
        // No media ceiling: a held session ends at HELD_MAX after it began.
        let (at, cause) = media_bound(started, 0, started, HELD_MAX);
        assert_eq!(at, started + Duration::from_secs(3600));
        assert!(matches!(cause, MediaEnd::HeldMax));
        // A media ceiling one second short of HELD_MAX ends it first; one equal to it does not.
        let (at, cause) = media_bound(started, 3599, started, HELD_MAX);
        assert_eq!(at, started + Duration::from_secs(3599));
        assert!(matches!(cause, MediaEnd::Ceiling));
        let (at, cause) = media_bound(started, 3600, started, HELD_MAX);
        assert_eq!(at, started + Duration::from_secs(3600));
        assert!(matches!(cause, MediaEnd::HeldMax));
    }

    #[test]
    fn forward_window_fires_at_its_published_value() {
        assert_eq!(FORWARD_WINDOW, Duration::from_secs(15));
    }
}
