// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The egress half of a port-driven session (IF §8.6, §12.3; PLANE-DRIVER.md slice 5, the part it left): the
//! old `far_end.rs` walk ([`EgressFarEnd`], async and token-bound) ported onto the port driver's seams.
//!
//! [`WalkMembers`] is [`Members`] and [`WalkSend`] is [`UpSend`] over any [`FarEnd`]: `next` is the walk's own
//! pick (breaker, permit, member set terminals, W_UPSTREAM through `allowed_member`, W_STICKY and the stream want
//! through the route), `open` is the far end's own `send` and `next` (the durable dispatch record, the member's
//! auth fields, the connector's open) with the reply read piece by piece, and the plane's verdicts are the
//! breaker's inputs (`failed` and `served` are `judged_stating`). Every step is awaited on the session's own task:
//! the egress holds no runtime handle, and the far end's I/O is woken where the session runs. The walk and its
//! carrier are static (generic over the [`FarEnd`]), so no step boxes a future; the far end is built from the
//! session's wants at the first pick, because the route it walks under (stream, affinity, pin) is only known once
//! the plane has forwarded.
//!
//! Every dial is judged. The connector judges the destination (the egress class of the member's Need, the guard's
//! name and address checks) as it always did; on top, core judges the transport with `transport_verdict` under the
//! plane instance's own core-held `accept` ([`UnitRoute::accept`], set by [`PortEgress`]): a plaintext target is
//! refused unless the instance's `insecure_transport.accept` holds `plaintext`. The plane never states or
//! chooses any of it.
//!
//! [`PortEgress`] is the production [`PortUpstream`] (an [`Egress`], a kernel, the member set the instance walks, how a
//! member reads as a plane `Target`); [`EgressProbes`] is its [`ProbeFar`], the probe service's side of the same
//! walk (`PortProbes`).

use std::hash::BuildHasher;
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use busbar_contract::caps::{Pass, Route};
use busbar_contract::conn::NeedId;
use busbar_contract::kept::Text;
use busbar_contract::transport::codes::{
    FAULT_CALLER, FAULT_HARD, FAULT_NONE, FAULT_RATE_LIMIT, FAULT_TRANSIENT,
};
use busbar_kernel_egress::ports::{
    Breaker, DestinationId, Outcome, ProbeDispatch, ReportedHardDown,
};
use busbar_plugin_sdk::host_side::caller::Accept;
use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::plane::{
    ATT_HARD, CARRIER_DEFAULT, FC_AUTH, FC_BILLING, FC_MEMBER_DOWN, FC_RATE_LIMIT,
    FC_RETRY_ELSEWHERE, MSG_BINARY, MSG_FIN, MSG_TEXT, OUTBOUND_NONE, TGT_SIGHT,
};
use busbar_ports::plane::core_carrier;
use busbar_ports::plane::wants::STICKY_KEY_MAX;

use super::far_end::{Egress, UnitRoute};
use super::port_probes::ProbeFar;
use super::port_serve::{Ran, SessionRun};
use super::port_session::{Owned, SessionError, UpExchange};
use super::port_upstream::{
    target_flags, Candidate, Chunk, Failure, Members, ProbeOutcome, RoutedHold, SendFailed,
    TargetIdentity, UpChunks, UpOpen, UpReply, UpSend, Wants, Whole,
};
use super::request_admission::{AdmittedRequest, RequestMemberSetReceipt, RequestWalk};
pub(crate) use super::route::operator_name;
use super::route::{FarEnd, FarPiece, OutboundRequest, Pick, RIDE_FRAMED_MESSAGES, RIDE_MESSAGES};
use super::timing::{AttemptLog, AttemptOpen, AttemptTiming};
use super::verify_step::SeatVerify;
use crate::hooks::RequestedSignals;
use crate::teller::Kernel;
use crate::upstreams::UpstreamDef;

/// The actual immutable definition retained by the route materializer.
#[derive(Clone)]
pub struct TargetDefinition(Arc<UpstreamDef>);

impl TargetDefinition {
    #[must_use]
    pub fn new(definition: Arc<UpstreamDef>) -> Self {
        Self(definition)
    }

    #[must_use]
    pub fn as_arc(&self) -> &Arc<UpstreamDef> {
        &self.0
    }
}

impl std::fmt::Debug for TargetDefinition {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TargetDefinition").finish_non_exhaustive()
    }
}

impl PartialEq for TargetDefinition {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}
impl Eq for TargetDefinition {}

/// How a member reads as the plane's `Target` (§6.1): the plane-owned provider keys, the base path, TGT_* flags
/// and the route's configured parameters. Operator vocabulary only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemberTarget {
    pub identity: TargetIdentity,
    /// Actual root-created definition; a matching name alone does not supply this association.
    pub definition: Option<TargetDefinition>,
    /// Optional operator-configured rate resource from this exact target record.
    pub resource: Option<Box<str>>,
    /// Exact admitted registration name. Provider catalog entries have no registration authority.
    pub registered_upstream: Option<Box<str>>,
    /// The plane-owned provider keys as one canonical JSON object.
    pub provider: Box<str>,
    pub base_path: Box<str>,
    pub flags: u32,
    pub params: Vec<(Box<str>, Box<str>)>,
}

impl MemberTarget {
    /// A member with no provider keys, no base path, no flags and no parameters.
    #[must_use]
    pub fn bare() -> Self {
        Self {
            identity: TargetIdentity::Registration,
            definition: None,
            resource: None,
            registered_upstream: None,
            provider: "{}".into(),
            base_path: "".into(),
            flags: 0,
            params: Vec::new(),
        }
    }
}

/// The exact selected `(member set, qualified member)` as a [`MemberTarget`]. Lookup never
/// falls back to an unqualified name; `None` makes the walk skip that member.
pub type Targets = Arc<dyn Fn(&str, &str) -> Option<MemberTarget> + Send + Sync>;

/// What one session needs of the egress side: the unit it bills to.
#[derive(Clone)]
pub struct SessionFacts {
    pub unit: busbar_contract::UnitKey,
    pub pending: Option<Arc<super::port_admission::Pending>>,
    /// The request's deadline (its DATA binding's), where it has one: what the walk judges an attempt it
    /// drops unfinished by.
    pub deadline: Option<std::time::Instant>,
    /// Where the walk notes its attempts for the unit's `busbar::request` summary
    /// ([`super::timing::UnitSummary`]); `None` while the summary is off: the walk keeps none.
    pub(crate) log: Option<AttemptLog>,
    /// The request's verified ID_SUBJECT (`None` = no principal, or the anonymous one): whose own connection a
    /// caller-mode member presents on the customer walk. Never read by an operator egress.
    pub subject: Option<Arc<str>>,
}

/// A seat's lane health ([`PortUpstream::usable`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LaneHealth {
    /// A member is one its breaker does not suppress.
    Usable,
    /// Every member is suppressed; the last of them since this Unix second (0 = unknown start).
    DownSince(u64),
}

/// One member-set member's breaker as the live generation holds it ([`PortUpstream::lane_breakers`]):
/// the configured lane it serves and what the breaker serving records into says of it.
#[derive(Clone, PartialEq, Eq)]
pub struct LaneBreaker<'s> {
    /// The member set whose walk reaches the member: the breaker cell the reading is of.
    pub set: &'s str,
    /// The lane's configured member: the member's operator name.
    pub lane: &'s str,
    /// The configured provider the member is served by.
    pub provider: &'s str,
    /// The provider's base URL, as the member's route dials it.
    pub base_url: &'s str,
    /// The Unix second the breaker began suppressing the member (0 = unknown start); `None`
    /// while no cell of it suppresses.
    pub suppressed_since: Option<u64>,
    /// The member's cell in this set admits a request now: not suppressed, no peer holding its
    /// recovery probe, its lifetime budget not spent.
    pub ready: bool,
    /// Whole seconds of cooldown the member's cell in this set has left, or zero.
    pub cooldown_remaining_s: u64,
    /// While suppressed: the reason the member's last stated hard-down gave, in the plane's own
    /// words; `None` while not suppressed or when no hard-down stated one.
    pub reason: Option<String>,
    /// The member is on its not-trusted hold (its far end's key moved from its pin, its certificate does
    /// not name the host, or it chains to no root the destination trusts), in words naming the trigger:
    /// `None` once a re-dial verified and lifted the hold, or while none was placed. The hold is a
    /// suppression of its own reason: the lane is not usable while it stands, and it closes itself.
    pub untrusted: Option<String>,
}

/// The base URL may carry userinfo, so it is never printed.
impl std::fmt::Debug for LaneBreaker<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LaneBreaker")
            .field("set", &self.set)
            .field("lane", &self.lane)
            .field("provider", &self.provider)
            .field("base_url", &"<redacted>")
            .field("suppressed_since", &self.suppressed_since)
            .field("ready", &self.ready)
            .field("cooldown_remaining_s", &self.cooldown_remaining_s)
            .field("reason", &self.reason)
            .field("untrusted", &self.untrusted)
            .finish()
    }
}

/// The production seam of `PortDriver::serve`: runs one session's walk. The seat holds it as a trait object, so this
/// is where a session crosses from dynamic to static dispatch, once: `walk` makes the walk's members and carrier
/// (concrete types) and awaits `run` over them, monomorphised for them. Its future is boxed: one allocation per
/// forwarded session, none per pick, send or reply chunk.
pub trait PortUpstream: Send + Sync {
    /// Read the immutable current target projection; this does not select or admit a dispatch.
    fn target(&self, _member_set: &str, _qualified_member: &str) -> Option<MemberTarget> {
        None
    }
    /// THE SEAT'S LANE HEALTH at `now` (whole wall seconds, the breaker's scale), as the live
    /// generation reads it: `None` = this walk has no member; `Some(LaneHealth::Usable)` = one of
    /// its members is one its breaker does not suppress (probes and traffic record into that
    /// breaker); `Some(LaneHealth::DownSince(s))` = the breaker holds every member off, the last
    /// of them since Unix second `s` (0 when every start is unknown). Reads only; admits nothing.
    fn usable(&self, _now: u64) -> Option<LaneHealth> {
        None
    }
    /// THE SEAT'S LANES AS ITS BREAKER HOLDS THEM at `now` (whole wall seconds): `visit` is handed
    /// every member of every member set this walk reaches, once per set, read from the breaker the live
    /// generation's traffic and probes record into (the source of [`Self::usable`]). Reads only;
    /// admits nothing. Default: no member.
    fn lane_breakers<'s>(&'s self, _now: u64, _visit: &mut dyn FnMut(LaneBreaker<'s>)) {}
    /// Visit the same members with the current reported cause for the member set and the destination.
    fn lane_breakers_with_causes<'s>(
        &'s self,
        now: u64,
        visit: &mut dyn FnMut(LaneBreaker<'s>, ReportedHardDown),
    ) {
        self.lane_breakers(now, &mut |lane| {
            let reported = lane.reason.is_some();
            visit(
                lane,
                ReportedHardDown {
                    member_set: reported,
                    destination: reported,
                },
            );
        });
    }
    fn walk<'a>(
        &'a self,
        facts: SessionFacts,
        run: SessionRun<'a>,
    ) -> BoxFut<'a, Result<Ran, SessionError>>;
    /// THE OPERATOR'S EGRESS (design log OPERATOR-EGRESS): the FORWARD of an admin route the
    /// operator chain admitted, walked for `operator` to the one member the plane names (its
    /// W_UPSTREAM) and to nothing else. No unit is opened and nothing is billed: the session's
    /// books are its audit rows. A walk that offers no operator egress refuses it, so the session
    /// is not driven (fail closed); nothing is dialled. The named member is verified as on every
    /// walk; only a FORWARD stating W_SIGHT is a sighting fetch (TGT_SIGHT, plain HTTP
    /// exchanges only), which reaches a member the trust book holds but has not approved.
    fn operator_walk<'a>(
        &'a self,
        _operator: &'a OperatorEgress,
        _facts: SessionFacts,
        _run: SessionRun<'a>,
    ) -> BoxFut<'a, Result<Ran, SessionError>> {
        Box::pin(async { Err(SessionError::NotDriven) })
    }
    /// A HOST-BOUND CHILD'S TARGET (LEDGER S-R11): whether `member` (an operator member name) is a
    /// member of the member set this walk walks: the one member a hook's child grant binds its child to,
    /// judged before the child opens anything. Default: no member, so a walk that cannot say
    /// serves no bound child (fail closed).
    fn reaches_member(&self, _member: &str) -> bool {
        false
    }
    /// The lane `member`'s money is priced and billed under when a host-bound child walks it: the
    /// walk's own shared text. Default: none, so no such child is admitted (fail closed).
    fn bound_lane(&self, _member: &str) -> Option<Arc<str>> {
        None
    }
    /// THE WALK OF A HOST-BOUND CHILD (LEDGER S-R11): this walk confined to the one member `member`
    /// of the member set it walks, on every pick, retry and spill. The plane's own wants (W_UPSTREAM,
    /// affinity) and a hook's ordering only narrow it further; nothing widens it. Default: refused,
    /// so the session is not driven and nothing is dialled (fail closed).
    fn bound_walk<'a>(
        &'a self,
        _member: &'a str,
        _facts: SessionFacts,
        _run: SessionRun<'a>,
    ) -> BoxFut<'a, Result<Ran, SessionError>> {
        Box::pin(async { Err(SessionError::NotDriven) })
    }
}

/// Who an operator egress runs for: the plane instance whose admin route stated the FORWARD and
/// the principal the admin gate admitted. Both are named by the egress's audit record.
#[derive(Clone, Debug)]
pub struct OperatorEgress {
    pub instance: String,
    pub principal: String,
}

/// The walk an admin route is handed ([`super::port_admin::answer`]): the seat's own walk, entered
/// only through [`PortUpstream::operator_walk`]. A session that carries a customer admission is
/// never walked here (an operator egress bills no one), and the customer walk is never reached
/// through it.
pub struct OperatorUpstream {
    inner: Arc<dyn PortUpstream>,
    operator: OperatorEgress,
}

impl OperatorUpstream {
    #[must_use]
    pub fn new(inner: Arc<dyn PortUpstream>, operator: OperatorEgress) -> Self {
        Self { inner, operator }
    }
}

impl PortUpstream for OperatorUpstream {
    fn walk<'a>(
        &'a self,
        facts: SessionFacts,
        run: SessionRun<'a>,
    ) -> BoxFut<'a, Result<Ran, SessionError>> {
        if facts.pending.is_some() {
            return Box::pin(async { Err(SessionError::NotDriven) });
        }
        self.inner.operator_walk(&self.operator, facts, run)
    }
}

/// The member in hand: its candidate and its provider.
type InHand = (Candidate, Box<str>);

/// The lane a member's money is priced, ledgered and metered under: its plane-qualified name
/// (`<instance><SEP><member>`), priced by its plane's own rate card. A provider catalog entry is a member of
/// its plane like any other (ROOT-TERM-CUT: no flat root rate card prices a bare wire name).
fn money_lane(member: &Candidate) -> &str {
    &member.qualified_member
}

/// Audit action: a request named a provider (W_PROVIDER) that no member of its walk is served by; it was
/// refused before any member was picked or dialled. The party is the provider word, the detail the member set.
pub const AUDIT_PROVIDER_UNSERVED: &str = "provider_unserved";

/// The most bytes of a plane-stated provider word an audit line carries.
const PROVIDER_WORD_LOGGED_MAX: usize = 128;

/// Whether some member the walk may take (`far`'s candidates: its grants, its binding and its provider
/// constraint applied) is served by the configured provider `word`. A far end that shows no candidates is
/// judged by its own walk alone, whose grants confine every pick to that provider's members.
fn serves<F: FarEnd>(far: &F, token: &Pass<Route>, word: &str) -> bool {
    let mut served = false;
    let shown = far.candidates(token, RequestedSignals::default(), &mut |facts, _| {
        served |= facts.provider.as_str() == word;
    });
    !shown || served
}

/// `word`, cut to at most [`PROVIDER_WORD_LOGGED_MAX`] bytes on a character boundary: the plane writes it.
fn bounded_word(word: &str) -> &str {
    let mut end = word.len().min(PROVIDER_WORD_LOGGED_MAX);
    while !word.is_char_boundary(end) {
        end -= 1;
    }
    &word[..end]
}

/// The unit's money follows `member` when it is the walk's member in hand: its lane and its
/// provider. One place for both moves: the member that served an ordinary answer, and the member
/// whose handshake an upgrade session's relay may commit to.
fn money_follows<F: FarEnd>(s: &Shared<'_, F>, member: &Candidate) {
    if let Some(pending) = &s.pending {
        s.selected.with(|held| {
            if let Some((selected, provider)) = held
                .as_ref()
                .filter(|(selected, ..)| selected.qualified_member == member.qualified_member)
            {
                pending.served(money_lane(selected), provider);
            }
        });
    }
}

/// One session's walk over a [`FarEnd`] built from the session's wants. What changes as the walk goes is kept in
/// [`Owned`] cells: the walk's members and its carrier both read it, across the awaits of the session's task.
struct Shared<'a, F: FarEnd> {
    make: &'a (dyn Fn(&Wants, Option<&RequestMemberSetReceipt>) -> F + Sync),
    far: OnceLock<F>,
    request_walk: Option<RequestWalk>,
    pending: Option<Arc<super::port_admission::Pending>>,
    admitted: OnceLock<AdmittedRequest>,
    selected: Owned<Option<InHand>>,
    token: &'a Pass<Route>,
    targets: &'a (dyn Fn(&str, &str) -> Option<MemberTarget> + Send + Sync),
    /// ONE-PATH step 2: every member in hand is verified before it is dialled.
    verify: &'a SeatVerify,
    /// Members Verify refused, and members it verified, in this walk: a walk that ends with none
    /// verified and one refused is refused as not trusted.
    untrusted: Owned<bool>,
    verified: Owned<bool>,
    /// The walk was refused before any pick: no member of it is served by the provider its request names
    /// (W_PROVIDER). Audited once, when it is found.
    unserved: Owned<bool>,
    /// This walk is an operator egress ([`PortUpstream::operator_walk`]): the one walk where a
    /// FORWARD stating W_SIGHT is the operator's sighting fetch. On every other walk W_SIGHT reaches
    /// no member.
    sighting: bool,
    /// The walk is a sighting fetch (W_SIGHT on an operator egress): its member is picked with
    /// TGT_SIGHT and every exchange must be [`sighting_fetch`].
    sight: Owned<bool>,
    /// Picks made so far (the walk's attempt number).
    picks: Owned<u32>,
    /// The member picked before the request's money ([`Members::choose`]): the next pick hands it
    /// out first, now its money is held at its price.
    chosen: Owned<Option<Candidate>>,
    /// The walk is choosing before the money: no admission exists yet to judge a lane unpriced by;
    /// the admission itself refuses unpriced usage for a principal with a spend budget.
    choosing: Owned<bool>,
    /// Whether the member in hand has already carried an exchange. Later exchanges must
    /// finish its prior admission and open a fresh one through `FarEnd::followup`.
    member_sent: Owned<bool>,
    /// The member (as the walk names it) and the member set in hand: the pick's own shared names.
    names: Owned<(Text, Text)>,
    /// The Retry-After the walk stated when it found no member left.
    exhausted_wait: Owned<Option<u32>>,
    /// The unit the walk's attempts are recorded under, and the request's deadline.
    unit: Option<u64>,
    deadline: Option<std::time::Instant>,
    /// Sends made so far (the attempt number of the `forward_once` span).
    attempts: Owned<u32>,
    /// The member in hand as the attempt records it, until it is sent.
    picked: Owned<Option<Picked>>,
    /// The attempt in flight: its span, boundaries and note.
    attempt: Owned<Option<AttemptTiming>>,
    /// Where the walk notes its attempts for the unit's summary: handed in ([`EgressWalk::log`])
    /// only while the per-request summary is enabled.
    log: Option<AttemptLog>,
}

impl<F: FarEnd> Drop for Shared<'_, F> {
    fn drop(&mut self) {
        // The walk is over: the attempt it left open ends ([`AttemptTiming`]'s drop judges how),
        // its note joining the others for the unit's summary, which the unit emits as it ends.
        drop(self.attempt.take());
    }
}

/// The member a pick put in hand, as its attempt records it.
struct Picked {
    lane: Box<str>,
    provider: Box<str>,
    route_wait: Option<Duration>,
}

impl<F: FarEnd> Shared<'_, F> {
    /// Whether an attempt's span or its note records anything (below the hot-path level with the
    /// summary off, no clock is read for an attempt).
    fn recording(&self) -> bool {
        self.log.is_some() || crate::observability::hotpath_enabled()
    }

    /// The member in hand is being sent: its attempt opens, beneath the unit's span. The attempt
    /// before it, if the walk left it open, ends here.
    fn open_attempt(&self, far: &F) {
        let attempt = self.attempts.get().saturating_add(1);
        self.attempts.set(attempt);
        let picked = self.picked.take();
        let (lane, provider, route_wait) = picked
            .as_ref()
            .map_or(("", "", None), |p| (&*p.lane, &*p.provider, p.route_wait));
        let timing = AttemptTiming::new(
            far.attempt_span(self.token),
            &AttemptOpen {
                unit: self.unit,
                attempt,
                route_wait,
                deadline: self.deadline,
                lane,
                provider,
                log: self.log.as_ref(),
            },
        );
        self.attempt.set(Some(timing));
    }

    /// The far end refused the send or failed it over before the plane saw it.
    /// Also the walk's failing over from the attempt the plane judged a failure.
    fn attempt_failed(&self, far: &F) {
        failed_over(far, self.token, Some(&self.attempt));
    }
    /// Whether the walk is refused for `word`, the provider its request names: already refused, or no
    /// candidate of `far` is served by it ([`serves`]), which is then recorded and audited, once.
    fn refuse_unserved(&self, far: &F, word: &str) -> bool {
        if self.unserved.get() {
            return true;
        }
        if serves(far, self.token, word) {
            return false;
        }
        self.unserved.set(true);
        let set = far.scope(self.token).map(|scope| scope.member_set);
        self.verify.audit.record(
            AUDIT_PROVIDER_UNSERVED,
            &self.verify.plane,
            bounded_word(word),
            set.as_ref().map_or("", Text::as_str),
        );
        true
    }

    fn far(&self, wants: &Wants) -> Option<&F> {
        if self.request_walk.is_some() && !self.admitted.get().is_some_and(AdmittedRequest::is_live)
        {
            tracing::warn!("the request's egress walk has no live admission; no member is picked");
            return None;
        }
        Some(self.far.get_or_init(|| (self.make)(wants, None)))
    }

    /// The far end a hook stage inspects and constrains. On a request's own walk it is the one
    /// `select_request` built from the request's resolved walk (the key's grant of it is already
    /// judged), and it is read BEFORE the request's money is asked: a hook that refuses must
    /// have spoken before any unit is opened. It is never built here, and nothing is picked or
    /// sent through it: every pick and send goes through [`Self::far`], which still needs the
    /// admitted request.
    fn inspected(&self, wants: &Wants) -> Option<&F> {
        if self.request_walk.is_some() {
            return self.far.get();
        }
        Some(self.far.get_or_init(|| (self.make)(wants, None)))
    }

    /// The far end's request for `exchange` as the member in hand, at the walk's attempt number.
    fn request(&self, exchange: UpExchange) -> Option<OutboundRequest> {
        let picks = self.picks.get();
        self.names
            .with(|(member, member_set)| request_of(member, member_set, picks, exchange))
    }
}

/// A walk over any [`FarEnd`]: the [`Members`] and the [`UpSend`] of one session, sharing its far end.
pub struct EgressWalk<'a, F: FarEnd> {
    shared: Shared<'a, F>,
}

impl<'a, F: FarEnd> EgressWalk<'a, F> {
    /// `make` builds the far end from the session's wants, at the first pick; `verify` judges every
    /// member it picks before it is dialled.
    pub fn new(
        make: &'a (dyn Fn(&Wants, Option<&RequestMemberSetReceipt>) -> F + Sync),
        token: &'a Pass<Route>,
        targets: &'a (dyn Fn(&str, &str) -> Option<MemberTarget> + Send + Sync),
        verify: &'a SeatVerify,
    ) -> Self {
        Self {
            shared: Shared {
                make,
                far: OnceLock::new(),
                request_walk: None,
                pending: None,
                admitted: OnceLock::new(),
                selected: Owned::new(None),
                token,
                targets,
                verify,
                untrusted: Owned::new(false),
                verified: Owned::new(false),
                unserved: Owned::new(false),
                sighting: false,
                sight: Owned::new(false),
                picks: Owned::new(0),
                chosen: Owned::new(None),
                choosing: Owned::new(false),
                member_sent: Owned::new(false),
                names: Owned::new((Text::EMPTY, Text::EMPTY)),
                exhausted_wait: Owned::new(None),
                unit: None,
                deadline: None,
                attempts: Owned::new(0),
                picked: Owned::new(None),
                attempt: Owned::new(None),
                log: None,
            },
        }
    }

    /// The unit this walk's attempts are recorded under.
    #[must_use]
    pub fn unit(mut self, unit: u64) -> Self {
        self.shared.unit = Some(unit);
        self
    }

    /// The request's deadline: an attempt the walk drops unfinished at or past it was cancelled by it.
    #[must_use]
    pub fn deadline(mut self, deadline: Option<std::time::Instant>) -> Self {
        self.shared.deadline = deadline;
        self
    }

    /// This walk is an operator egress: a FORWARD stating W_SIGHT is the operator's sighting fetch
    /// of its one named member. Only [`PortUpstream::operator_walk`] builds such a walk.
    #[must_use]
    pub(crate) fn operator_sighting(mut self) -> Self {
        self.shared.sighting = true;
        self
    }

    /// Where the walk notes each attempt it makes for the unit's `busbar::request` summary;
    /// `None` (the summary is off) keeps no note and reads no clock for one.
    #[must_use]
    pub(crate) fn log(mut self, log: Option<AttemptLog>) -> Self {
        self.shared.log = log;
        self
    }

    pub(crate) fn pending(
        mut self,
        pending: Arc<super::port_admission::Pending>,
    ) -> Result<Self, super::request_admission::AdmissionError> {
        self.shared.request_walk = Some(RequestWalk::new(pending.context())?);
        self.shared.pending = Some(pending);
        Ok(self)
    }

    /// The far end, once the first pick built it.
    #[must_use]
    pub fn far(&self) -> Option<&F> {
        self.shared.far.get()
    }

    #[must_use]
    pub fn members(&self) -> WalkMembers<'_, 'a, F> {
        WalkMembers(&self.shared)
    }

    #[must_use]
    pub fn sender(&self) -> WalkSend<'_, 'a, F> {
        WalkSend(&self.shared)
    }
}

/// [`Members`] over a [`FarEnd`].
pub struct WalkMembers<'s, 'a, F: FarEnd>(&'s Shared<'a, F>);

/// [`UpSend`] over a [`FarEnd`].
pub struct WalkSend<'s, 'a, F: FarEnd>(&'s Shared<'a, F>);

/// The breaker's reading of the plane's verdict (the old `OnPieceOut::fault`). FC_MEMBER_DOWN is the
/// member down for every request until its breaker recovers, whatever the verdict (on an attempt that
/// presented the caller's own credential the breaker table reads it as the caller's fault and records nothing). FC_RETRY_ELSEWHERE is a
/// request this member cannot serve and another may: nothing counts against the member's health. ATT_HARD is
/// a hard-down only with FC_AUTH or FC_BILLING (plane.rs, docs/circuit-breaker.md "Hard-down vs transient"):
/// a hard-down benches the member for the sticky cooldown on one answer, so ATT_HARD with any other class,
/// one core does not know included, is a transient that counts toward the trip.
fn fault_of(failure: &Failure) -> u8 {
    if failure.class == FC_MEMBER_DOWN
        || (failure.verdict == ATT_HARD && matches!(failure.class, FC_AUTH | FC_BILLING))
    {
        FAULT_HARD
    } else if failure.verdict == ATT_HARD {
        FAULT_TRANSIENT
    } else if failure.class == FC_RATE_LIMIT {
        FAULT_RATE_LIMIT
    } else if failure.class == FC_RETRY_ELSEWHERE {
        FAULT_CALLER
    } else {
        FAULT_TRANSIENT
    }
}

impl<F: FarEnd + Send> Members for WalkMembers<'_, '_, F> {
    fn request_walk(&self) -> Option<&RequestWalk> {
        self.0.request_walk.as_ref()
    }

    fn select_request(&mut self, receipt: &RequestMemberSetReceipt, wants: &Wants) -> bool {
        let Some(key) = receipt.walk_key() else {
            return false;
        };
        if self.0.request_walk.is_none() || self.0.far.get().is_some() {
            return false;
        }
        let far = (self.0.make)(wants, Some(receipt));
        if far
            .scope(self.0.token)
            .as_ref()
            .is_none_or(|scope| scope.member_set != key)
        {
            return false;
        }
        self.0.far.set(far).is_ok()
    }

    fn provider_unserved(&mut self, wants: &Wants) -> bool {
        let s = self.0;
        let (Some(word), Some(far)) = (wants.provider.as_deref(), s.far.get()) else {
            return false;
        };
        s.refuse_unserved(far, word)
    }

    fn admit_request(&mut self, request: &AdmittedRequest) -> bool {
        let Some(walk) = self.0.request_walk.as_ref() else {
            return false;
        };
        let Some(far) = self.0.far.get() else {
            return false;
        };
        if !request.accepts_walk(walk)
            || far
                .scope(self.0.token)
                .as_ref()
                .is_none_or(|scope| Some(scope.member_set.as_str()) != request.walk_key())
        {
            return false;
        }
        self.0.admitted.set(request.clone()).is_ok()
    }
    fn hook_remaining(&self) -> Option<usize> {
        self.0.far.get()?.remaining(self.0.token)
    }
    fn hook_failure(&self) -> Option<&str> {
        self.0.far.get()?.failure(self.0.token)
    }

    fn hook_candidates(
        &mut self,
        wants: &Wants,
        signals: RequestedSignals,
        each: &mut dyn FnMut(super::hooks::CandidateFacts, &Text),
    ) -> bool {
        self.0
            .inspected(wants)
            .is_some_and(|far| far.candidates(self.0.token, signals, each))
    }

    fn hook_scope(&mut self, wants: &Wants) -> Option<super::RoutedScope> {
        let far = self.0.inspected(wants)?;
        let mut scope = far.scope(self.0.token)?;
        // HOOKS-ATTACH: the registration the call is routed to, as the FORWARD names it: the
        // member it pins (W_UPSTREAM), else the member or set it selects (W_MEMBER). Where a
        // registration of the seat attaches its own `hooks:` list, that list is selected beside the
        // walk's, and a call naming none (on the registration walk) or naming one its walk does not
        // route to is refused by `Bindings::select`, never given the walk's table.
        if let Some(named) = wants.upstream.as_deref().or(wants.member.as_deref()) {
            let name = std::str::from_utf8(operator_name(named.as_bytes())).ok()?;
            scope.container = Text::from(Arc::<str>::from(name));
        }
        Some(scope)
    }

    fn hook_constrain(&mut self, wants: &Wants, constraint: super::hooks::Constraint) -> bool {
        let Some(far) = self.0.inspected(wants) else {
            return false;
        };
        if !far.candidates(self.0.token, RequestedSignals::default(), &mut |_, _| {}) {
            return false;
        }
        if let Some(log) = &self.0.log {
            let ordered = constraint.order.is_some() || constraint.prioritize.is_some();
            log.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .route_policy = constraint.policy.as_ref().filter(|_| ordered).cloned();
        }
        far.constrain(self.0.token, constraint);
        true
    }

    async fn choose(&mut self, wants: &Wants) -> RoutedHold {
        // The pick the walk would make first, made now: verified as every pick is, in hand, never
        // dialled until the money is held. No member: the walk's candidates are held at their dearest.
        self.0.choosing.set(true);
        let picked = self.next(wants).await;
        self.0.choosing.set(false);
        match picked {
            Some(candidate) => {
                let lane = Arc::from(money_lane(&candidate));
                self.0.chosen.set(Some(candidate));
                RoutedHold::Member(lane)
            }
            None => self.dearest(wants),
        }
    }

    async fn next(&mut self, wants: &Wants) -> Option<Candidate> {
        let s = self.0;
        // The member chosen before the money goes first, its pick already in hand; one whose lane the
        // admitted rate card cannot price is passed over, as any such pick is.
        if let Some(chosen) = s.chosen.take() {
            if !s
                .pending
                .as_ref()
                .is_some_and(|pending| pending.lane_unpriced(money_lane(&chosen)))
            {
                return Some(chosen);
            }
        }
        s.selected.set(None);
        if wants.sight {
            // A sighting fetch is the operator's own act (W_SIGHT): a caller's request or a bound
            // child stating it reaches no member, and the session is refused as not trusted.
            if !s.sighting {
                tracing::warn!(
                    "a sighting fetch was stated outside an operator egress; no member is reached"
                );
                s.untrusted.set(true);
                return None;
            }
            s.sight.set(true);
        }
        let far = s.far(wants)?;
        // The provider the request names (W_PROVIDER) and no member of its walk served by it: refused before any
        // member is picked or dialled, audited once (2A-sec W_PROVIDER ruling). A request's own walk
        // was already refused at its resolution, before the money (`provider_unserved`); this is the walk with no
        // request admission. The walk's own grants confine every later pick to that provider's members
        // (`UnitRoute::provider`).
        if let Some(word) = wants.provider.as_deref() {
            if s.unserved.get() || (s.picks.get() == 0 && s.refuse_unserved(far, word)) {
                return None;
            }
        }
        // The picks are made under the needs in force (a retry elsewhere may have raised them).
        far.need(s.token, &wants.needs);
        loop {
            let n = s.picks.get().saturating_add(1);
            s.picks.set(n);
            // The pick's wait is read only while an attempt's span or note records it.
            let began = s.recording().then(super::timing::traced_now);
            let picked = far.member(s.token, n).await;
            let route_wait =
                began.map(|began| super::timing::traced_now().saturating_duration_since(began));
            let detail = match picked {
                Pick::Member {
                    name,
                    member_set,
                    caller_owned,
                    provider,
                } => {
                    let Some(target) = (s.targets)(&member_set, &name) else {
                        tracing::warn!(member_set = %member_set, member = %name, "the picked member has no target in this seat; the walk passes it over");
                        continue;
                    };
                    // The plane's candidate states its member set and member as its own text, and whether
                    // this attempt presents the caller's own credential (TGT_CALLER_OWNED).
                    let candidate = Candidate {
                        member_set: member_set.as_str().into(),
                        upstream: String::from_utf8_lossy(operator_name(name.as_bytes())).into(),
                        qualified_member: name.as_str().into(),
                        identity: target.identity,
                        resource: target.resource,
                        provider: target.provider,
                        base_path: target.base_path,
                        // The operator's sighting fetch is a sighting (TGT_SIGHT): the plane is told
                        // so, and Verify judges it as it judges a sighting probe.
                        flags: if s.sight.get() {
                            target_flags(target.flags, caller_owned) | TGT_SIGHT
                        } else {
                            target_flags(target.flags, caller_owned)
                        },
                        params: target.params,
                    };
                    // VERIFY (ONE-PATH step 2): a member the operator's approval does not cover is
                    // never dialled (audited `destination_unverified`); the walk moves on.
                    if s.verify
                        .member(&candidate.upstream, candidate.flags)
                        .is_err()
                    {
                        s.untrusted.set(true);
                        continue;
                    }
                    s.verified.set(true);
                    // A member whose lane the request's rate card cannot price is never dialled:
                    // the call is refused before it is served, never served as free (#42).
                    if !s.choosing.get()
                        && s.pending
                            .as_ref()
                            .is_some_and(|pending| pending.lane_unpriced(money_lane(&candidate)))
                    {
                        tracing::warn!(
                            member = %candidate.upstream,
                            "the rate card in force names no price for this member's lane; it is not dialled"
                        );
                        continue;
                    }
                    // The names in hand are the pick's own: moved in, nothing copied.
                    s.names.set((name, member_set));
                    s.member_sent.set(false);
                    s.picked.set(Some(Picked {
                        lane: candidate.qualified_member.clone(),
                        provider: provider.as_str().into(),
                        route_wait,
                    }));
                    s.selected
                        .set(Some((candidate.clone(), provider.as_str().into())));
                    return Some(candidate);
                }
                Pick::Exhausted {
                    retry_after,
                    detail,
                    ..
                } => {
                    tracing::warn!(picks = n, failure = ?far.failure(s.token), unsent = ?far.unsent(s.token), "the egress walk exhausted its members");
                    s.exhausted_wait.set(retry_after);
                    detail
                }
                Pick::Vetoed { text, .. } => {
                    tracing::warn!(
                        picks = n,
                        text,
                        "DIAG-B10 the egress walk exhausted on a veto"
                    );
                    text
                }
                Pick::Refused(reason) => {
                    tracing::warn!(
                        picks = n,
                        reason = reason.as_str(),
                        "DIAG-B10 the egress walk exhausted on a refusal"
                    );
                    s.log.as_ref()?;
                    reason.as_str()
                }
            };
            if let Some(log) = &s.log {
                log.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .walk_detail = (!detail.is_empty()).then_some(detail);
            }
            return None;
        }
    }

    fn declined(&mut self, _member: &Candidate) {
        self.0.selected.set(None);
        // Never dialled and nothing to charge: the next pick settles the attempt and frees its permit.
    }

    fn failed(&mut self, member: &Candidate, failure: &Failure) {
        self.failed_stating(member, failure, "");
    }

    fn failed_stating(&mut self, _member: &Candidate, failure: &Failure, reason: &str) {
        if let Some(far) = self.0.far.get() {
            // The plane's own wait (a body Retry-After it read) and its words for why ride with its verdict into
            // the breaker (§12.3): a hard-down retains the reason as an operator diagnostic.
            let wait = (failure.retry_after_s > 0).then_some(failure.retry_after_s);
            let reason = (!reason.is_empty()).then_some(reason);
            far.judged_waiting(self.0.token, fault_of(failure), wait, reason);
            // The walk fails over from the attempt the plane judged.
            self.0.attempt_failed(far);
        }
    }

    fn classified(&mut self, _member: &Candidate, failure: &Failure, reason: &str) {
        if let Some(far) = self.0.far.get() {
            let wait = (failure.retry_after_s > 0).then_some(failure.retry_after_s);
            let reason = (!reason.is_empty()).then_some(reason);
            far.classified(self.0.token, fault_of(failure), wait, reason);
        }
    }

    fn served(&mut self, member: &Candidate) {
        let s = self.0;
        if let Some(far) = s.far.get() {
            far.judged_stating(s.token, FAULT_NONE, None);
            // IF §12.12 C1 side effect: a caller-mode member served the uncredentialed first contact without a
            // challenge: the unit was served anonymously, and its summary says so.
            if far.uncredentialed(s.token) {
                if let Some(log) = &s.log {
                    log.lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .credential = Some(super::timing::CREDENTIAL_NONE_UNCHALLENGED);
                }
            }
        }
        s.attempt.with(|attempt| {
            if let Some(attempt) = attempt.as_mut() {
                attempt.served();
            }
        });
        // The unit's money follows the member that served it: its lane and its provider.
        money_follows(s, member);
    }

    fn answered_session(&mut self, member: &Candidate) {
        // An upgrade session's usage is stated while its relay runs: its money follows the member
        // whose handshake was answered, before the walk judges the attempt served.
        money_follows(self.0, member);
    }

    fn retry_after(&self) -> Option<u32> {
        let s = self.0;
        // A walk that ended on a member whose credential could not be presented is no overload: a retry
        // meets the same refusal, so the exhausted answer states no wait (P094 ruling, NEEDS 163).
        if s.far
            .get()
            .is_some_and(|far| far.credential_refused(s.token))
        {
            return None;
        }
        // Nor is a walk that met a far end not trusted: a retry meets the same far end.
        if s.far.get().is_some_and(|far| far.untrusted(s.token)) {
            return None;
        }
        // Nor one no member of which is served by the provider its request names: a retry names it again.
        if s.unserved.get() {
            return None;
        }
        s.exhausted_wait.get()
    }

    fn unsent(&self) -> Option<u32> {
        let s = self.0;
        // Only a pre-byte class is named: a local fault (Internal) is the host's own and no reason of the walk's.
        s.far
            .get()?
            .unsent(s.token)
            .filter(|code| code.unsent())
            .map(|code| code.code())
    }

    fn refusal(&self) -> Option<u32> {
        let s = self.0;
        // No member of the walk is served by the provider the request names (W_PROVIDER): not found, alike on
        // every plane, which renders it in its own words.
        if s.unserved.get() {
            return Some(busbar_plugin_sdk::fail::refused::R_NOT_FOUND);
        }
        // No verified member remained: the unit is refused as not trusted, alike on every plane.
        if s.untrusted.get() && !s.verified.get() {
            return Some(busbar_plugin_sdk::fail::refused::R_NOT_TRUSTED);
        }
        // A member's far end was refused at its handshake as not the destination configured (its key moved
        // from its pin, its certificate does not name the host, or it chains to no root the destination trusts): a possible interception is refused as not
        // trusted, never answered as an outage (OWNER RULING 6).
        if s.far.get().is_some_and(|far| far.untrusted(s.token)) {
            return Some(busbar_plugin_sdk::fail::refused::R_NOT_TRUSTED);
        }
        // IF §12.12 C3: a member challenge of the walk found the caller's challenged re-authorizations at their
        // cap: denied, never sent to connect again.
        if s.far.get().is_some_and(|far| far.challenge_denied(s.token)) {
            return Some(busbar_plugin_sdk::fail::refused::R_DENIED);
        }
        // The last member wanted the caller's own connection, which the caller does not hold; or (C4) the walk
        // ended with no success after at least one member challenge was recorded.
        self.connect_required()
            .or_else(|| self.challenge_url())
            .map(|_| busbar_plugin_sdk::fail::refused::R_CONNECT_REQUIRED)
            // The last member was a Caller source refused for the caller's own key (CALLER-KEY rule 7): 401, its
            // cause as the far end stated it: the key on the carrier refused, or no key on it.
            .or_else(|| {
                self.caller_carrier().map(|_| {
                    if s.far
                        .get()
                        .is_some_and(|far| far.caller_key_refused(s.token))
                    {
                        busbar_plugin_sdk::fail::refused::R_BAD_CREDENTIAL
                    } else {
                        busbar_plugin_sdk::fail::refused::R_AUTH_REQUIRED
                    }
                })
            })
    }

    fn connect_required(&self) -> Option<Box<str>> {
        let s = self.0;
        s.far.get()?.connect_required(s.token)
    }

    fn challenge_url(&self) -> Option<Box<str>> {
        let s = self.0;
        s.far.get()?.challenge_url(s.token)
    }

    async fn challenged(&mut self, _member: &Candidate, challenge: &str) {
        let s = self.0;
        if let Some(far) = s.far.get() {
            far.challenged(s.token, challenge).await;
        }
    }

    fn caller_carrier(&self) -> Option<Box<str>> {
        let s = self.0;
        s.far.get()?.caller_carrier(s.token)
    }
}

/// The far end's request for `exchange` as `member` in `member_set`, attempt `attempt`: the exchange moves
/// in, its header list, method, path, scope and body become the request's own with no copy, and its
/// outbound mode is the request's `no_member_auth`. `None` = an exchange this carrier does not send
/// (another carrier, no method or path).
///
/// A framed-duplex exchange (owner decision 18) is the handshake request of a framed far end: it
/// rides the member's framed transport ([`RIDE_MESSAGES`]), its verb is GET when the plane stated none,
/// and it has no body (a handshake has none: an exchange that states one is not sent). The member's
/// credential leads its head exactly as an HTTP request's does; the handshake's own lines are the
/// transport's and are never taken from the plane's head (the connector drops them).
/// A framed-messages exchange keeps its method and body and selects the carrier on the member's need.
fn request_of(
    member: &Text,
    member_set: &Text,
    attempt: u32,
    exchange: UpExchange,
) -> Option<OutboundRequest> {
    let need = match exchange.carrier {
        CARRIER_DEFAULT | core_carrier::HTTP => 0,
        core_carrier::FRAMED_MESSAGES => RIDE_FRAMED_MESSAGES,
        core_carrier::FRAMED_DUPLEX => RIDE_MESSAGES,
        _ => return None,
    };
    let duplex = need == RIDE_MESSAGES;
    let UpExchange {
        outbound,
        method,
        path,
        scope,
        headers: fields,
        body,
        open: open_body,
        origin_path,
        ..
    } = exchange;
    if duplex && !body.is_empty() {
        return None;
    }
    let verb = match method {
        Some(method) => method.into_boxed_bytes().into_vec(),
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "once per framed upstream attempt that states no method: a fixed 3-byte GET verb the outbound request owns"
            )
        )]
        None if duplex => b"GET".to_vec(),
        None => return None,
    };
    Some(OutboundRequest {
        member: member.clone(),
        member_set: member_set.clone(),
        attempt_no: attempt,
        verb,
        target: path?.into_boxed_bytes().into_vec(),
        fields,
        body,
        need,
        text: false,
        scope: scope.map(|scope| scope.into_boxed_bytes().into_vec()),
        no_member_auth: outbound == OUTBOUND_NONE,
        open_body,
        origin_path,
    })
}

/// Whether `exchange` is one a sighting fetch (W_SIGHT) may send: one plain HTTP request and reply
/// (the plane's own listing request for the member, as in a TGT_SIGHT probe: a self-description document's GET, a
/// capability server's own listing call), never a framed handshake or a message on an open exchange. An
/// operator egress has no caller, so no caller's bytes can be in it; it never opens a stream to an
/// unapproved member.
fn sighting_fetch(exchange: &UpExchange) -> bool {
    matches!(exchange.carrier, CARRIER_DEFAULT | core_carrier::HTTP) && exchange.msgs.is_empty()
}

/// The rest of a reply, read from the far end as the plane takes it, on the session's task.
pub struct Chunks<'a, F: FarEnd> {
    far: &'a F,
    token: &'a Pass<Route>,
    pending: Option<Chunk>,
    done: bool,
    /// The messages the `upstream` answer wrote beside a framed handshake head: written after the 101.
    queued: Vec<(u32, Vec<u8>)>,
    /// The attempt opened its request body (UP_OPEN): an orderly close ends only its request half, and the
    /// answer is still read after it.
    open_body: bool,
    /// The code the far end closed with, from the cut piece that ended the read (`FarPiece::close_code`).
    closed: Option<u32>,
    /// The walk's attempt in flight, which observes every piece read (none on a probe).
    attempt: Option<&'a Owned<Option<AttemptTiming>>>,
}

/// `piece` of the reply is read: the attempt in flight observes it.
fn observe(attempt: Option<&Owned<Option<AttemptTiming>>>, piece: &FarPiece) {
    if let Some(attempt) = attempt {
        attempt.with(|attempt| {
            if let Some(attempt) = attempt.as_mut() {
                attempt.piece(piece);
            }
        });
    }
}

/// The far end has no piece left: its reply ended where its last piece did.
fn ran_out(attempt: Option<&Owned<Option<AttemptTiming>>>) {
    observe(
        attempt,
        &FarPiece {
            last: true,
            ..FarPiece::default()
        },
    );
}

impl<F: FarEnd> UpChunks for Chunks<'_, F> {
    fn response_released(&mut self) {
        self.far.taken(self.token);
    }

    async fn next(&mut self) -> Result<Option<Chunk>, SendFailed> {
        if let Some(chunk) = self.pending.take() {
            return Ok(Some(chunk));
        }
        while !self.done {
            let Some(piece) = self.far.next(self.token).await else {
                self.done = true;
                ran_out(self.attempt);
                break;
            };
            observe(self.attempt, &piece);
            if piece.last {
                self.done = true;
                if piece.cut {
                    return Err(SendFailed);
                }
            }
            if piece.bytes.is_empty() {
                continue;
            }
            return Ok(Some(if piece.fields {
                Chunk::Trailers(piece.bytes)
            } else {
                Chunk::Body(piece.bytes)
            }));
        }
        Ok(None)
    }

    /// The far end's next message piece. The read is the far end's own (`FarEnd::next`): dropped while it
    /// waits, it has taken nothing.
    async fn next_message(&mut self) -> Result<Option<super::port_duplex::UpMessage>, SendFailed> {
        // Bytes that came with the handshake answer's head are not a message: a 101 has no body.
        self.pending = None;
        while !self.done {
            let Some(piece) = self.far.next(self.token).await else {
                self.done = true;
                ran_out(self.attempt);
                break;
            };
            observe(self.attempt, &piece);
            if piece.last {
                self.done = true;
                if piece.cut {
                    self.closed = piece.close_code;
                    return Err(SendFailed);
                }
            }
            if piece.fields {
                continue;
            }
            let flags = match piece.message {
                Some(message) => {
                    let kind = match message.text {
                        Some(true) => MSG_TEXT,
                        // A table that does not say what the message is hands it on as bytes.
                        Some(false) | None => MSG_BINARY,
                    };
                    if message.fin {
                        kind | MSG_FIN
                    } else {
                        kind
                    }
                }
                // A far end that states no messages: nothing but its end is read.
                None if piece.bytes.is_empty() => continue,
                None => MSG_BINARY | MSG_FIN,
            };
            return Ok(Some(super::port_duplex::UpMessage {
                flags,
                bytes: piece.bytes,
            }));
        }
        Ok(None)
    }

    fn open_request_body(&self) -> bool {
        self.open_body
    }

    async fn write_message(&mut self, flags: u32, bytes: Vec<u8>) -> bool {
        if self.done && !self.open_body {
            return false;
        }
        self.far
            .write(
                self.token,
                OutboundRequest {
                    body: bytes,
                    text: flags & MSG_TEXT != 0,
                    ..OutboundRequest::default()
                },
            )
            .await
    }

    async fn close(&mut self, orderly: bool) -> bool {
        if self.done && !self.open_body {
            return false;
        }
        let ended = self.far.close(self.token, orderly).await;
        // An open body whose end went out: the far end's answer goes on. Any other close reads nothing more.
        self.done |= !(self.open_body && orderly && ended);
        self.open_body = false;
        !self.done
    }

    fn take_queued(&mut self) -> Vec<(u32, Vec<u8>)> {
        std::mem::take(&mut self.queued)
    }

    fn close_code(&self) -> Option<u32> {
        self.closed
    }

    fn own_fault(&self) -> bool {
        self.far.own_fault(self.token)
    }
}

/// The rest of a reply's body, read to its end: the first body chunk's own buffer becomes the body and a later
/// chunk is appended to it (trailers are not body).
async fn whole_body<R: UpChunks>(rest: &mut R) -> Result<Vec<u8>, SendFailed> {
    let mut body: Option<Vec<u8>> = None;
    while let Some(chunk) = rest.next().await? {
        if let Chunk::Body(bytes) = chunk {
            match &mut body {
                None => body = Some(bytes),
                Some(body) => body.extend_from_slice(&bytes),
            }
        }
    }
    Ok(body.unwrap_or_default())
}

/// Sends `exchange` through `far` and reads the reply's head. `attempt`: the walk's attempt in flight, which
/// observes the reply (`None` on a probe, which is no request's attempt). `queued`: the messages the `upstream`
/// answer wrote for the far end. On an open body (UP_OPEN) they are more of it, written in plane order right
/// after the opening and before the head is read; every attempt writes its own answer's, so a failover sends
/// them again. On a framed handshake they wait for the 101 (the relay writes them first).
async fn open_on<'a, F: FarEnd>(
    far: &'a F,
    token: &'a Pass<Route>,
    request: OutboundRequest,
    queued: Vec<(u32, Vec<u8>)>,
    attempt: Option<&'a Owned<Option<AttemptTiming>>>,
) -> Result<UpOpen<Chunks<'a, F>>, SendFailed> {
    let open_body = request.open_body;
    if !far.send(token, request).await {
        failed_over(far, token, attempt);
        return Err(SendFailed);
    }
    read_open_with_messages(far, token, open_body, queued, attempt).await
}

async fn read_open_with_messages<'a, F: FarEnd>(
    far: &'a F,
    token: &'a Pass<Route>,
    open_body: bool,
    queued: Vec<(u32, Vec<u8>)>,
    attempt: Option<&'a Owned<Option<AttemptTiming>>>,
) -> Result<UpOpen<Chunks<'a, F>>, SendFailed> {
    let queued = if open_body {
        write_opening(far, token, queued).await?
    } else {
        queued
    };
    let mut opened = read_open(far, token, attempt).await?;
    opened.rest.queued = queued;
    opened.rest.open_body = open_body;
    Ok(opened)
}

/// Write complete opening messages before reading the head. The relay completes a trailing fragment.
async fn write_opening<F: FarEnd>(
    far: &F,
    token: &Pass<Route>,
    queued: Vec<(u32, Vec<u8>)>,
) -> Result<Vec<(u32, Vec<u8>)>, SendFailed> {
    let mut partial: Option<(u32, Vec<u8>)> = None;
    for (flags, bytes) in queued {
        let (kind, body) = match partial.take() {
            Some((kind, mut prior)) => {
                prior.extend_from_slice(&bytes);
                (kind, prior)
            }
            None => (flags, bytes),
        };
        if flags & MSG_FIN == 0 {
            partial = Some((kind, body));
            continue;
        }
        let request = OutboundRequest {
            body,
            text: kind & MSG_TEXT != 0,
            ..OutboundRequest::default()
        };
        if !far.write(token, request).await {
            return Err(SendFailed);
        }
    }
    Ok(partial.map_or_else(Vec::new, |piece| vec![piece]))
}

/// The far end refused the send, or its walk's own table failed it over: the attempt ends as a retry, for the
/// reason the far end names.
fn failed_over<F: FarEnd>(
    far: &F,
    token: &Pass<Route>,
    attempt: Option<&Owned<Option<AttemptTiming>>>,
) {
    if let Some(attempt) = attempt {
        let reason = far.failure(token);
        attempt.with(|attempt| {
            if let Some(attempt) = attempt.as_mut() {
                attempt.retry(reason);
            }
        });
    }
}

async fn read_open<'a, F: FarEnd>(
    far: &'a F,
    token: &'a Pass<Route>,
    attempt: Option<&'a Owned<Option<AttemptTiming>>>,
) -> Result<UpOpen<Chunks<'a, F>>, SendFailed> {
    let Some(first) = far.next(token).await else {
        ran_out(attempt);
        return Err(SendFailed);
    };
    observe(attempt, &first);
    // The walk's own status table failed this attempt over before the plane could see it.
    if first.fail_over {
        failed_over(far, token, attempt);
        return Err(SendFailed);
    }
    if first.last && first.cut {
        return Err(SendFailed);
    }
    let (code, _class) = first.status.ok_or(SendFailed)?;
    let status = match u16::try_from(code) {
        Ok(0) | Err(_) => 200,
        Ok(status) => status,
    };
    // The first piece is taken apart: its bytes move into the pending chunk, its head into the open.
    let pending = if first.bytes.is_empty() {
        None
    } else if first.fields {
        Some(Chunk::Trailers(first.bytes))
    } else {
        Some(Chunk::Body(first.bytes))
    };
    Ok(UpOpen {
        status,
        headers: first.head,
        rest: Chunks {
            far,
            token,
            pending,
            done: first.last,
            queued: Vec::new(),
            open_body: false,
            closed: None,
            attempt,
        },
    })
}

impl<'s, 'w, F: FarEnd + Send> UpSend for WalkSend<'s, 'w, F> {
    type Rest<'a>
        = Chunks<'a, F>
    where
        Self: 'a;

    async fn open<'a>(
        &'a mut self,
        _member: &'a Candidate,
        exchange: UpExchange,
    ) -> Result<UpOpen<Chunks<'a, F>>, SendFailed> {
        let s = self.0;
        if s.request_walk.is_some() && !s.admitted.get().is_some_and(AdmittedRequest::is_live) {
            return Err(SendFailed);
        }
        let far = s.far.get().ok_or(SendFailed)?;
        // A sighting fetch is one plain request and reply: it never opens a stream or sends a message
        // to the member it sights.
        if s.sight.get() && !sighting_fetch(&exchange) {
            tracing::warn!(
                "a sighting fetch's exchange is not a plain HTTP request; it is not sent"
            );
            return Err(SendFailed);
        }
        // Messages the plane wrote beside a framed handshake head wait for the 101 (no message is sent
        // before it): the relay writes them first. On an open body they go out before the head ([`open_on`]).
        let mut exchange = exchange;
        let queued = std::mem::take(&mut exchange.msgs);
        let request = s.request(exchange).ok_or(SendFailed)?;
        let opened = if s.member_sent.get() {
            // The plane requested this exchange only after the previous reply completed without
            // a failing verdict. Retire that response before rechecking the same member's
            // admission; sending on its ended attempt would read the previous completion.
            far.judged_stating(s.token, FAULT_NONE, None);
            s.attempt.with(|attempt| {
                if let Some(attempt) = attempt.as_mut() {
                    attempt.served();
                }
            });
            let sent = far.followup(s.token, request).await;
            s.open_attempt(far);
            if !sent {
                s.attempt_failed(far);
                return Err(SendFailed);
            }
            let mut opened = read_open(far, s.token, Some(&s.attempt)).await?;
            opened.rest.queued = queued;
            opened
        } else {
            s.member_sent.set(true);
            s.open_attempt(far);
            // `open_on` hands the queued messages on: written before the head on an open body, held for
            // the 101 otherwise.
            open_on(far, s.token, request, queued, Some(&s.attempt))
                .await
                .inspect_err(|_| {
                    tracing::warn!(
                        failure = far.failure(s.token),
                        unsent = ?far.unsent(s.token),
                        credential_refused = far.credential_refused(s.token),
                        "the first exchange's response did not open"
                    );
                })?
        };
        Ok(opened)
    }

    async fn follow<'a>(
        &'a mut self,
        _member: &'a Candidate,
        exchange: UpExchange,
    ) -> Result<UpOpen<Chunks<'a, F>>, SendFailed> {
        let s = self.0;
        if s.request_walk.is_some() && !s.admitted.get().is_some_and(AdmittedRequest::is_live) {
            return Err(SendFailed);
        }
        let far = s.far.get().ok_or(SendFailed)?;
        // Every exchange of a sighting fetch is one plain request and reply (W_SIGHT): a further one the
        // plane opens to the same member (the next page of its listing, the session handshake a capability server
        // needs before it lists) is sent as the first was; a stream, another carrier or a message never is.
        if s.sight.get() && !sighting_fetch(&exchange) {
            tracing::warn!(
                "a sighting fetch's further exchange is not a plain HTTP request; it is not sent"
            );
            return Err(SendFailed);
        }
        let mut exchange = exchange;
        let queued = std::mem::take(&mut exchange.msgs);
        let id = exchange.id;
        let request = s.request(exchange).ok_or_else(|| {
            tracing::warn!(exchange = id, "a further exchange has no sendable request");
            SendFailed
        })?;
        // The exchange in hand was read to its end and the plane went on from it: it is judged answered, which
        // settles its dispatch and leaves its member the one a further exchange continues on.
        far.judged_stating(s.token, FAULT_NONE, None);
        s.attempt.with(|attempt| {
            if let Some(attempt) = attempt.as_mut() {
                attempt.served();
            }
        });
        s.open_attempt(far);
        // A fresh admitted dispatch on that member: its admission and credential are checked again.
        if !far.followup(s.token, request).await {
            failed_over(far, s.token, Some(&s.attempt));
            return Err(SendFailed);
        }
        let mut opened = read_open(far, s.token, Some(&s.attempt))
            .await
            .inspect_err(|_| {
                tracing::warn!(
                    exchange = id,
                    failure = far.failure(s.token),
                    unsent = ?far.unsent(s.token),
                    "a further exchange was sent but its response did not open"
                );
            })?;
        opened.rest.queued = queued;
        Ok(opened)
    }
}

/// The affinity key as the walk's sticky-routing number: the sanctioned hasher (foldhash, ruling 311) under its
/// fixed seed, so a key maps to the same number in every process of a build, as before.
fn affinity_of(key: &str) -> u64 {
    foldhash::fast::FixedState::default().hash_one(key)
}

/// The affinity key a request's own header states, as the walk's sticky number: the value of header `name`
/// (case-insensitive), when it is present, non-empty and within the sticky bound. `None`: no key in that header.
pub(crate) fn header_affinity(http: &super::port::HttpIn, name: &str) -> Option<u64> {
    let mut key = None;
    http.each_header(|field, value| {
        if key.is_none() && field.eq_ignore_ascii_case(name) {
            key = std::str::from_utf8(value)
                .ok()
                .map(str::trim)
                .filter(|v| !v.is_empty() && v.len() <= STICKY_KEY_MAX)
                .map(affinity_of);
        }
    });
    key
}

/// The route one session walks under, from what the plane wanted (§8.6).
pub(crate) fn route_of(
    member_set: Text,
    unit: busbar_contract::UnitKey,
    accept: Accept,
    wants: &Wants,
) -> UnitRoute {
    UnitRoute {
        #[cfg_attr(
            not(test),
            expect(
                clippy::disallowed_methods,
                reason = "once per walk built: one copy of the FORWARD's W_UPSTREAM name, a record of a plane answer already held under the plane instance's per-call max_out (plugin-loader/src/chains.rs Registry::max_out_of: D_MAX_OUT clamped at Ceilings::max_out_plane = limits.request_body_max_bytes, default DEFAULT_REQUEST_BODY_MAX_BYTES 32 MiB, at most REQUEST_BODY_MAX_BYTES_CEIL 1 GiB, busbar-kernel/src/config/limits.rs; refused past it on every grow, busbar-plugin-sdk/src/host_side/out_bufs.rs HostOut::room); the route owns it for the walk"
            )
        )]
        allowed_member: wants.upstream.as_deref().map(str::to_owned),
        provider: wants.provider.clone(),
        unit,
        member_set,
        affinity: wants.sticky.as_deref().map(affinity_of),
        wants_stream: wants.stream,
        accept,
        ..UnitRoute::default()
    }
}

/// One walked member of a [`SeatMemberSet`]: the destination it is in the walk, the configured upstream it is, and the
/// need its connections open on (the member's index, declared by the root on the connection table).
#[derive(Clone, PartialEq, Eq)]
pub struct SeatMember {
    pub destination: DestinationId,
    pub upstream: Box<str>,
    pub need: NeedId,
    pub url: Box<str>,
}

/// The member's URL is not printed: a configured URL may carry credentials (printable-url).
impl std::fmt::Debug for SeatMember {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeatMember")
            .field("destination", &self.destination)
            .field("upstream", &self.upstream)
            .field("need", &self.need)
            .finish_non_exhaustive()
    }
}

/// One admitted probe row. Destination alone cannot choose a member set's target or credential policy.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProbeTarget {
    pub destination: DestinationId,
    pub member_set: String,
    pub qualified_member: String,
}

impl ProbeTarget {
    /// Display spelling only; lookup always uses `qualified_member` intact.
    pub fn name(&self) -> &str {
        std::str::from_utf8(operator_name(self.qualified_member.as_bytes()))
            .expect("a qualified UTF-8 member has a UTF-8 display name")
    }
}

/// The member set a plane instance walks, composed from its configured upstreams (K9). Every upstream with a `url` is one
/// member, in name order, named `<instance>\x1f<upstream>` (the lane spelling the walk's pins and the billing lane
/// read back with `operator_name`); a `command` upstream is reached over a channel and is never walked. The set is
/// named after the instance. A route carries the upstream's operator CA as extra anchors and its one SPKI pin; what
/// this path cannot enforce yet (two or more pins, a client identity) refuses the composition, so a configured
/// check is never silently dropped.
pub struct SeatMemberSet {
    /// The member set the instance's sessions walk.
    pub member_set: String,
    pub member_sets: foldhash::HashMap<Text, busbar_kernel_egress::MemberSet>,
    pub routes: foldhash::HashMap<DestinationId, super::far_end::MemberRoute>,
    pub members: Vec<SeatMember>,
    /// What the operator wrote of each set's members for the ordering hooks ([`Egress::described`]).
    pub described:
        foldhash::HashMap<Text, Arc<foldhash::HashMap<String, super::far_end::MemberFacts>>>,
}

pub use crate::off_path::plane_port_egress::upstream_targets;

/// The production [`PortUpstream`]: the instance's member set walked over the kernel's [`Egress`].
pub struct PortEgress {
    pub(crate) egress: Arc<Egress>,
    kernel: Arc<Kernel>,
    pub(crate) member_set: String,
    pub(crate) accept: Accept,
    targets: Targets,
    verify: SeatVerify,
    /// Each member a host-bound child may be bound to, by its operator name, with the walk it then takes.
    /// Built at the first child that asks, never for a seat no hook binds.
    bound: std::sync::OnceLock<foldhash::HashMap<Box<str>, super::far_end::Bound>>,
}

impl PortEgress {
    /// `member_set` is the member set the plane instance walks, `accept` its core-held `insecure_transport.accept`
    /// (`Accept::default()` = verified TLS only), `targets` how a member reads as a plane `Target`,
    /// `verify` the instance's Verify every walk runs on each member before dialling it.
    #[must_use]
    pub fn new(
        egress: Arc<Egress>,
        kernel: Arc<Kernel>,
        member_set: String,
        accept: Accept,
        targets: Targets,
        verify: SeatVerify,
    ) -> Self {
        Self {
            bound: std::sync::OnceLock::new(),
            egress,
            kernel,
            member_set,
            accept,
            targets,
            verify,
        }
    }

    /// The far end one session walks: the unit's route under the wants the plane forwarded with (and, for a
    /// selected request, its member-set receipt). The walk builds it at its first pick. `head`: the request's
    /// admitted head, which only a walk of a Caller-source member set captures anything of (CALLER-KEY rule 5).
    pub(crate) fn far_end(
        &self,
        facts: &SessionFacts,
        head: Option<&super::port::HttpIn>,
        wants: &Wants,
        receipt: Option<&RequestMemberSetReceipt>,
    ) -> super::far_end::EgressFarEnd<'_> {
        self.far_end_bound(facts, head, None, wants, receipt)
    }

    /// [`Self::far_end`], confined to `bound` (a host-bound child's member, [`PortUpstream::bound_walk`])
    /// when there is one: a present member grant naming exactly that member of the member set walked denies
    /// every other member and every other set, on fallback and retry too.
    pub(crate) fn far_end_bound(
        &self,
        facts: &SessionFacts,
        head: Option<&super::port::HttpIn>,
        bound: Option<&str>,
        wants: &Wants,
        receipt: Option<&RequestMemberSetReceipt>,
    ) -> super::far_end::EgressFarEnd<'_> {
        // A name that is no bound member's binds the walk to nothing.
        let bound = bound.map(|member| self.bound_of(member).cloned().unwrap_or_default());
        let set = receipt
            .and_then(RequestMemberSetReceipt::walk_key)
            .or_else(|| bound.as_ref().map(|bound| bound.member_set.as_str()))
            .unwrap_or(&self.member_set);
        // The unit routes under the member sets' own shared name for its set.
        let mut route = route_of(
            self.egress.member_set_name(set),
            facts.unit,
            self.accept,
            wants,
        );
        route.subject.clone_from(&facts.subject);
        // XC-F10: a member the request pinned (W_UPSTREAM), admitted over its failover member set, is offered
        // first and no longer confines the walk to itself; the set's grants on the receipt still do.
        if let Some(first) = receipt.and_then(RequestMemberSetReceipt::first) {
            route.first = Some(first.into());
            route.allowed_member = None;
        }
        // `affinity.header_name` is honored: the set's configured header, when the request carries one, is the
        // walk's sticky key (a plane's own W_STICKY stays when the header is absent).
        if let Some(key) = head
            .zip(
                self.egress
                    .member_sets
                    .get(route.member_set.as_str())
                    .and_then(|walked| walked.affinity_header.as_deref()),
            )
            .and_then(|(http, name)| header_affinity(http, name))
        {
            route.affinity = Some(key);
        }
        // CALLER-KEY rule 5 (designer 2A-sec P1): what the walk holds of the head is a fact of its ROUTE, fixed at
        // assembly: only a walk of a Caller-source member set captures the carrier lines its members read, copied
        // once into wiped bytes (`AdmittedHead`), shared by its attempts and wiped with the route. A walk of any
        // other set, and every walk on a seat with no Caller-source member (rule 9), captures nothing. by1 (designer
        // 2A-sec 21:33 / 21:40): a capture needs a caller-credential grant judged for the set and carried by the
        // walk, its receipt; a receipt-less walk captures nothing, whatever the set.
        route.admitted = head
            .filter(|_| receipt.is_some())
            .zip(
                self.egress
                    .caller_fields
                    .as_deref()
                    .and_then(|routes| routes.fields(set)),
            )
            .map(|(http, fields)| {
                // The unit the walk serves, for its one audit row (designer 2A-sec Q1, Q3): its verified principal
                // (anonymous when none) and the configured name of its member set.
                http.caller_head(
                    fields,
                    crate::auth_bindings::caller_source::CallerUnit {
                        unit: facts.unit.get(),
                        principal: facts
                            .subject
                            .as_deref()
                            .map_or_else(|| crate::auth::native_chain::ANONYMOUS.into(), Box::from),
                        set: route.member_set.as_str().into(),
                    },
                )
            });
        if let Some(receipt) = receipt {
            route.native_member_grants = Some(Arc::clone(receipt.shared_member_grants()));
        }
        route.bound = bound;
        self.egress.unit(route).needing(&wants.needs)
    }

    /// The walk a host-bound child bound to `member` takes, if `member` may be bound.
    fn bound_of(&self, member: &str) -> Option<&super::far_end::Bound> {
        self.bound
            .get_or_init(|| {
                crate::off_path::plane_port_egress::bound_members(&self.egress, &self.member_set)
            })
            .get(member)
    }

    /// How a member of this walk reads as a plane `Target`.
    pub(crate) fn targets(&self) -> &(dyn Fn(&str, &str) -> Option<MemberTarget> + Send + Sync) {
        &*self.targets
    }

    /// A fresh route token for one session's walk.
    pub(crate) fn token(&self) -> Pass<Route> {
        Pass::<Route>::mint_bound(self.kernel.seal(), self.kernel.next_call())
    }

    /// Read-only admission for a held HTTP channel (a hold, F2 §C.1): `destinations` are the seat's HTTP
    /// registrations by name; one whose destination this generation's retained breaker suppresses is refused.
    /// Built once per seat; the closure is asked once per hold opened.
    pub fn hold_admission(
        &self,
        destinations: foldhash::HashMap<String, DestinationId>,
    ) -> Arc<dyn Fn(&str) -> bool + Send + Sync> {
        let egress = self.egress.clone();
        Arc::new(move |name| {
            destinations.get(name).is_some_and(|destination| {
                !(egress.breaker)()
                    .suppressing(*destination, egress.clock.now().wall_ns / 1_000_000_000)
            })
        })
    }

    /// The probe service's side of this walk over `members` (member index, its destination and configured name).
    #[must_use]
    pub fn probes(&self, members: Vec<ProbeTarget>) -> EgressProbes {
        EgressProbes {
            egress: Arc::clone(&self.egress),
            kernel: Arc::clone(&self.kernel),
            accept: self.accept,
            members,
            targets: Arc::clone(&self.targets),
        }
    }
}

impl PortUpstream for PortEgress {
    fn target(&self, set: &str, qualified_member: &str) -> Option<MemberTarget> {
        (self.targets)(set, qualified_member)
    }

    fn usable(&self, now: u64) -> Option<LaneHealth> {
        let breaker = (self.egress.breaker)();
        let mut down = None;
        for member in self
            .egress
            .member_sets
            .values()
            .flat_map(|set| set.members().iter())
        {
            match breaker.suppressed_since(member.destination, now) {
                None => return Some(LaneHealth::Usable),
                Some(since) => down = Some(down.map_or(since, |last: u64| last.max(since))),
            }
        }
        down.map(LaneHealth::DownSince)
    }

    fn lane_breakers<'s>(&'s self, now: u64, visit: &mut dyn FnMut(LaneBreaker<'s>)) {
        self.lane_breakers_with_causes(now, &mut |lane, _| visit(lane));
    }

    fn lane_breakers_with_causes<'s>(
        &'s self,
        now: u64,
        visit: &mut dyn FnMut(LaneBreaker<'s>, ReportedHardDown),
    ) {
        let breaker = (self.egress.breaker)();
        let token = self.token();
        for (set, walked) in &self.egress.member_sets {
            for member in walked.members() {
                let Some(route) = self.egress.routes.get(&member.destination) else {
                    continue;
                };
                let suppressed_since = breaker.suppressed_since(member.destination, now);
                let reported = suppressed_since.map_or_else(ReportedHardDown::default, |_| {
                    breaker.reported_hard_down(set.as_str(), member.destination)
                });
                visit(
                    LaneBreaker {
                        set: set.as_str(),
                        lane: std::str::from_utf8(operator_name(member.name.as_str().as_bytes()))
                            .expect("a qualified UTF-8 member has a UTF-8 operator name"),
                        provider: route.provider.as_str(),
                        base_url: &route.base_url,
                        suppressed_since,
                        ready: breaker.ready(set.as_str(), member.destination, now, &token),
                        cooldown_remaining_s: breaker.cooldown_remaining(
                            set.as_str(),
                            member.destination,
                            now,
                            &token,
                        ),
                        reason: suppressed_since
                            .and_then(|_| breaker.hard_down_reason(member.destination)),
                        // Named while the member's not-trusted hold stands: the breaker's one fact.
                        untrusted: breaker
                            .held_untrusted(set.as_str(), member.destination)
                            .then(|| self.egress.telemetry.untrusted_reason(member.destination))
                            .flatten(),
                    },
                    reported,
                );
            }
        }
    }

    fn walk<'a>(
        &'a self,
        facts: SessionFacts,
        run: SessionRun<'a>,
    ) -> BoxFut<'a, Result<Ran, SessionError>> {
        Box::pin(async move {
            let token = self.token();
            let head = run.head;
            let make = |wants: &Wants, receipt: Option<&RequestMemberSetReceipt>| {
                self.far_end(&facts, head, wants, receipt)
            };
            let mut walk = EgressWalk::new(&make, &token, self.targets(), &self.verify)
                .unit(facts.unit.get())
                .deadline(facts.deadline)
                .log(facts.log.clone());
            if let Some(pending) = &facts.pending {
                walk = walk
                    .pending(Arc::clone(pending))
                    .map_err(|_| SessionError::NotDriven)?;
            }
            let (mut members, mut sender) = (walk.members(), walk.sender());
            Box::pin(run.run(&mut members, &mut sender)).await
        })
    }

    fn reaches_member(&self, member: &str) -> bool {
        self.bound_of(member).is_some()
    }

    fn bound_lane(&self, member: &str) -> Option<Arc<str>> {
        match self.bound_of(member)?.member.as_ref()? {
            Text::Shared(lane) => Some(Arc::clone(lane)),
            // No configured member is a word of the program.
            Text::Fixed(_) => None,
        }
    }

    fn bound_walk<'a>(
        &'a self,
        member: &'a str,
        facts: SessionFacts,
        run: SessionRun<'a>,
    ) -> BoxFut<'a, Result<Ran, SessionError>> {
        Box::pin(async move {
            if !self.reaches_member(member) {
                return Err(SessionError::NotDriven);
            }
            let token = self.token();
            let head = run.head;
            let make = |wants: &Wants, receipt: Option<&RequestMemberSetReceipt>| {
                self.far_end_bound(&facts, head, Some(member), wants, receipt)
            };
            let mut walk = EgressWalk::new(&make, &token, self.targets(), &self.verify)
                .unit(facts.unit.get())
                .deadline(facts.deadline)
                .log(facts.log.clone());
            if let Some(pending) = &facts.pending {
                walk = walk
                    .pending(Arc::clone(pending))
                    .map_err(|_| SessionError::NotDriven)?;
            }
            let (mut members, mut sender) = (walk.members(), walk.sender());
            Box::pin(run.run(&mut members, &mut sender)).await
        })
    }

    fn operator_walk<'a>(
        &'a self,
        operator: &'a OperatorEgress,
        facts: SessionFacts,
        run: SessionRun<'a>,
    ) -> BoxFut<'a, Result<Ran, SessionError>> {
        Box::pin(async move {
            // An operator egress carries no customer admission: it opens no unit and bills no one.
            if facts.pending.is_some() {
                return Err(SessionError::NotDriven);
            }
            let token = self.token();
            // The member the plane named (its W_UPSTREAM; empty = none), read once, at the first pick.
            let asked: OnceLock<Box<str>> = OnceLock::new();
            let make = |wants: &Wants, _receipt: Option<&RequestMemberSetReceipt>| {
                let named =
                    asked.get_or_init(|| wants.upstream.as_deref().unwrap_or_default().into());
                self.operator_far_end(named, wants)
            };
            // The operator egress is the one walk where W_SIGHT is a sighting fetch of the named
            // member (the operator-sighting connect design); a FORWARD without it is verified as every walk is.
            let walk = EgressWalk::new(&make, &token, self.targets(), &self.verify)
                .deadline(facts.deadline)
                .operator_sighting();
            let (mut members, mut sender) = (walk.members(), walk.sender());
            let ran = Box::pin(run.run(&mut members, &mut sender)).await;
            // Every operator egress the plane asked for is recorded, whoever it reached: applied
            // when the named member answered, rejected when nothing was reached.
            if let Some(named) = asked.get() {
                let reached = ran.as_ref().is_ok_and(|ran| ran.member.is_some());
                crate::cold::plane_driver::operator_egress_audit(
                    &operator.instance,
                    named,
                    reached,
                    &operator.principal,
                );
            }
            ran
        })
    }
}

/// The probe service's far end: one probe exchange to one member, judged like any other dial, and the finding
/// handed to the breaker.
pub struct EgressProbes {
    pub(crate) egress: Arc<Egress>,
    kernel: Arc<Kernel>,
    pub(crate) accept: Accept,
    members: Vec<ProbeTarget>,
    targets: Targets,
}

/// The probe exchange of one member: a far end built for that destination alone, its reply read whole.
pub struct ProbeSender {
    breaker: Arc<dyn Breaker>,
    dispatch: ProbeDispatch,
    pub(crate) egress: Arc<Egress>,
    kernel: Arc<Kernel>,
    pub(crate) accept: Accept,
    selected: ProbeTarget,
    timeout: Duration,
    /// The far end's own reading of the answer last read ([`UpSend::reading`]).
    read: Option<Outcome>,
    /// A sighting's exchange (TGT_SIGHT): a member whose row takes no credential is reached too.
    sighting: bool,
}

impl ProbeSender {
    async fn reply(
        &mut self,
        member: &Candidate,
        exchange: UpExchange,
    ) -> Result<UpReply, SendFailed> {
        self.read = None;
        if member.member_set.as_ref() != self.selected.member_set
            || member.qualified_member.as_ref() != self.selected.qualified_member
            || exchange.carrier == core_carrier::FRAMED_MESSAGES
        {
            return Err(SendFailed);
        }
        let far = self
            .egress
            .probe_selected_as(
                &self.selected.member_set,
                &self.selected.qualified_member,
                self.selected.destination,
                self.timeout,
                self.sighting,
            )
            .ok_or(SendFailed)?
            .accepting(self.accept);
        let token = Pass::<Route>::mint_bound(self.kernel.seal(), self.kernel.next_call());
        let Pick::Member {
            name, member_set, ..
        } = far.member(&token, 1).await
        else {
            return Err(SendFailed);
        };
        let request = request_of(&name, &member_set, 1, exchange).ok_or(SendFailed)?;
        let mut open = open_on(&far, &token, request, Vec::new(), None).await?;
        let reply = UpReply {
            status: open.status,
            body: whole_body(&mut open.rest).await?,
            headers: open.headers,
        };
        // The far end's own reading of this answer: the round's finding where the plane states none.
        self.read = far.probe_read();
        Ok(reply)
    }
}

impl UpSend for ProbeSender {
    type Rest<'a> = Whole;

    async fn open<'a>(
        &'a mut self,
        member: &'a Candidate,
        exchange: UpExchange,
    ) -> Result<UpOpen<Whole>, SendFailed> {
        self.reply(member, exchange).await.map(UpReply::opened)
    }

    fn reading(&self) -> Option<Outcome> {
        self.read
    }
}

impl ProbeFar for EgressProbes {
    fn suppressing(&self, member: usize) -> bool {
        self.members.get(member).is_some_and(|selected| {
            (self.egress.breaker)().suppressing(
                selected.destination,
                self.egress.clock.now().wall_ns / 1_000_000_000,
            )
        })
    }

    fn candidate(&self, member: usize) -> Option<Candidate> {
        let selected = self.members.get(member)?;
        let target = (self.targets)(&selected.member_set, &selected.qualified_member)?;
        Some(Candidate {
            member_set: selected.member_set.clone().into(),
            qualified_member: selected.qualified_member.clone().into(),
            identity: target.identity,
            resource: target.resource,
            upstream: selected.name().into(),
            provider: target.provider,
            base_path: target.base_path,
            // A probe presents no caller's credential (a member that relays one is never probed).
            flags: target_flags(target.flags, false),
            params: target.params,
        })
    }

    type Sender = ProbeSender;

    fn sender(&self, member: usize, timeout: Duration) -> Option<ProbeSender> {
        self.sender_as(member, timeout, false)
    }

    fn sight_sender(&self, member: usize, timeout: Duration) -> Option<ProbeSender> {
        self.sender_as(member, timeout, true)
    }

    fn reported(&self, member: usize, outcome: ProbeOutcome) {
        let breaker = (self.egress.breaker)();
        self.record_probe(member, outcome, &*breaker, ProbeDispatch::begin());
    }

    fn reported_from(&self, member: usize, outcome: ProbeOutcome, sender: &Self::Sender) {
        self.record_probe(member, outcome, &*sender.breaker, sender.dispatch);
    }
}

impl EgressProbes {
    /// The carrier of one probe (or, `sighting`, one sighting) exchange to `member`.
    fn sender_as(&self, member: usize, timeout: Duration, sighting: bool) -> Option<ProbeSender> {
        let selected = self.members.get(member)?;
        // A member that relays the caller's own credential is never probed or sighted.
        self.egress.probe_selected_as(
            &selected.member_set,
            &selected.qualified_member,
            selected.destination,
            timeout,
            sighting,
        )?;
        Some(ProbeSender {
            breaker: (self.egress.breaker)(),
            dispatch: ProbeDispatch::begin(),
            egress: Arc::clone(&self.egress),
            kernel: Arc::clone(&self.kernel),
            accept: self.accept,
            selected: selected.clone(),
            timeout,
            read: None,
            sighting,
        })
    }

    fn record_probe(
        &self,
        member: usize,
        outcome: ProbeOutcome,
        breaker: &dyn Breaker,
        dispatch: ProbeDispatch,
    ) {
        let Some(selected) = self.members.get(member) else {
            return;
        };
        let outcome = match outcome {
            ProbeOutcome::Healthy => Outcome::Success,
            ProbeOutcome::Unhealthy => Outcome::Transient { retry_after: None },
            ProbeOutcome::Declined => return,
            // The plane's verdict, read as the request path reads it (`failed`): its fault and its own wait.
            ProbeOutcome::Failed(failure) => {
                breaker
                    .classify(
                        selected.destination,
                        busbar_kernel_egress::ports::UpstreamStatus {
                            fault: busbar_contract::transport::wire::WireFault::from_code(
                                fault_of(&failure),
                            ),
                            retry_after: (failure.retry_after_s > 0)
                                .then_some(failure.retry_after_s),
                            ..busbar_kernel_egress::ports::UpstreamStatus::default()
                        },
                    )
                    .outcome
            }
            // The plane stated no reading: the far end's own, by the request path's table.
            ProbeOutcome::Read(outcome) => outcome,
        };
        // A probe's definitive answer trips every member-set cell of the lane at once (`hard_down_all`).
        if outcome == Outcome::HardDown {
            crate::diagnostics::diag_warn!(
                crate::diagnostics::LANE_HARD_DOWN_ALL_CELLS,
                member_set = %selected.member_set,
                lane = self.egress.telemetry.lane(selected.destination),
                "a probe answered a definitive failure: the lane is hard-down in every member set for the sticky cooldown (recovers via half-open probe)"
            );
        }
        let token = Pass::<Route>::mint_bound(self.kernel.seal(), self.kernel.next_call());
        breaker.probed_after(
            selected.destination,
            outcome,
            self.egress.clock.now().wall_ns / 1_000_000_000,
            &token,
            dispatch,
        );
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_egress_tests.rs"]
mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_attempt_timing_tests.rs"]
mod attempt_timing_tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
mod limit_bounds {
    use super::*;

    #[test]
    fn provider_word_logged_max_admits_n_and_refuses_n_plus_one() {
        assert_eq!(PROVIDER_WORD_LOGGED_MAX, 128);
        let at_limit = "p".repeat(128);
        assert_eq!(bounded_word(&at_limit), at_limit);
        let over = "p".repeat(129);
        assert_eq!(bounded_word(&over), "p".repeat(128));
        // A character straddling the bound is dropped whole, never cut.
        let straddling = format!("{}é", "p".repeat(127));
        assert_eq!(straddling.len(), 129);
        assert_eq!(bounded_word(&straddling), "p".repeat(127));
    }
}
