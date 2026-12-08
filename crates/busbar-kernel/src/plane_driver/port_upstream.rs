// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Upstream exchanges over the plane port (IF §8.6, §12.3; PLANE-DRIVER.md slice 5).
//!
//! One attempt of a forwarded session is: the member walk picks a [`Candidate`], core calls `upstream` with the
//! [`TargetIn`] it makes ([`Candidate::with_target`]), the plane answers the exchange it wants sent (or
//! ATT_DECLINE, and the walk moves on without dialling), the far end is sent it ([`UpSend`]), and its reply is fed
//! back as `piece(FROM_UPSTREAM)` HEAD, BODY and END, whose answer classifies the attempt: ATT_RETRY and ATT_HARD
//! are the walk's failures ([`Members::failed`], with the plane's class and Retry-After), anything else serves.
//! [`run_attempts`] is that loop over two seams: [`Members`], the egress walk and its breaker, and [`UpSend`], the
//! carrier. A send that fails before any reply fails the member over without asking the plane (nothing reached
//! it). The intents an answer to a reply piece states are resolved as the session's own are ([`Task::resolve`]):
//! the answers they provoke (a TRUST_VERIFY's verdict, a LOOKUP's records) go on the attempt as that answer
//! does, before the next piece is fed. Probes ([`probe_member`], FB_PROBES) run the same exchange once against one member; a failed probe call
//! waits as `RetrySite::PlaneProbe` says ([`probe_wait`]).
//!
//! The plane's calls are synchronous entries made between awaits on the request's own task; the walk, the send
//! and the reply are awaited. Every seam here is static: the session is generic over its walk and its carrier, so
//! no seam call boxes a future.

use std::future::Future;
use std::time::Duration;

use busbar_contract::transport::fields::lines;
use busbar_kernel_egress::ports::Outcome;
use busbar_plugin_sdk::fail::refused::{R_CONNECT_REQUIRED, R_NO_ROUTE};
use busbar_plugin_sdk::plane::{
    ATT_DECLINE, ATT_HARD, ATT_RETRY, FC_AUTH, FC_SERVER, FROM_UPSTREAM, F_ASK_PENDING,
    F_MEMBER_REFUSAL, F_PROBE_OK, P_BODY, P_END, P_ERROR, P_HEAD, P_TRAILERS, TGT_CALLER_OWNED,
    W_MEMBER, W_NEEDS, W_PROVIDER, W_SIGHT, W_STICKY, W_STREAM, W_UPSTREAM,
};
use busbar_plugin_sdk::records::{self, Reply, Writer};
use busbar_plugin_sdk::types::{Bytes, Pair, Str};
use busbar_ports::codec::plane::{encode_refusal, encode_upstream_head};
use busbar_ports::plane::wants::STICKY_KEY_MAX;
use busbar_ports::plane::TargetIn;
use busbar_ports::{FactVal, PortError};

use super::port_intents::Resolver;
use super::port_serve::Books;
use super::port_session::{
    hand_out, within_budget, AttemptItem, Calls, ClientSink, Effects, OutputWindow, SessionError,
    Task, ToClient, UpExchange, Violation,
};
use super::HeadFields;
use crate::retry::{Retry, RetryPolicy, RetrySite};

// Test support: how many times this thread read a FORWARD's wants ([`Wants::from_facts`]).
#[cfg(test)]
thread_local! {
    pub(crate) static FROM_FACTS_READS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// What a FORWARD asked core to choose candidates by (§8.6 wants). A key stated with the wrong shape, and any
/// key core does not read, is ignored. Core reads names only: what a member is to the plane (a wire name, a
/// server, a peer) it never learns.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Wants {
    /// W_MEMBER: the member, or member group, of the route's walk the request names (the selector the one
    /// walk resolves).
    pub member: Option<Box<str>>,
    /// W_STREAM: the client asked for a streamed answer.
    pub stream: bool,
    /// W_UPSTREAM: the walk tries only this member and never reroutes.
    pub upstream: Option<Box<str>>,
    /// W_STICKY: the sticky-routing key (≤ 256 bytes).
    pub sticky: Option<Box<str>>,
    /// W_SIGHT: the FORWARD is the operator's sighting fetch of its W_UPSTREAM member, never a
    /// forwarded request. Only an operator egress walks it (`port_egress`); every other walk that
    /// reads it reaches no member.
    pub sight: bool,
    /// W_NEEDS: the capacities a member must carry to be walked, one per name, in the order first stated.
    pub needs: Needs,
    /// W_PROVIDER (plane revision 3): the configured provider the request names. A member-selection constraint:
    /// the walk takes only the members that provider serves, and refuses the request before any dial when none
    /// of its member set is (2A-sec W_PROVIDER ruling).
    pub provider: Option<Box<str>>,
}

/// One need of a request (W_NEEDS `<want-key>=<decimal u64>`): the member must carry the tag
/// `capacity.<name>` at or above `at_least`. The name is the plane's own (D_WANT_KEY), opaque to core.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Need {
    pub name: Box<str>,
    pub at_least: u64,
}

/// A request's needs keyed by name (one least per name), in the order each name was first stated.
/// Raising a name already held is a lookup, never a walk of the needs.
#[derive(Debug, Default)]
pub struct Needs(indexmap::IndexMap<Box<str>, u64, foldhash::fast::RandomState>);

impl Needs {
    /// Every need of `needs` raised into one set, in order (what `FromIterator` and the `From`s build).
    fn raised(needs: impl IntoIterator<Item = Need>) -> Self {
        let mut held = Self::default();
        for need in needs {
            held.raise(need);
        }
        held
    }

    /// Holds `need`: a name already needed holds the stricter of the two, a new name joins the needs.
    pub fn raise(&mut self, need: Need) {
        let least = self.0.entry(need.name).or_insert(need.at_least);
        *least = (*least).max(need.at_least);
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// Each need as its name and least, in the order first stated.
    pub fn iter(&self) -> impl Iterator<Item = (&str, u64)> {
        self.0.iter().map(|(name, least)| (&**name, *least))
    }
}

impl Clone for Needs {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }

    /// Takes `source`'s needs into the storage already held.
    fn clone_from(&mut self, source: &Self) {
        self.0.clone_from(&source.0);
    }
}

/// Two need lists are equal when they hold the same needs in the same order.
impl PartialEq for Needs {
    fn eq(&self, other: &Self) -> bool {
        self.len() == other.len() && self.iter().eq(other.iter())
    }
}

impl Eq for Needs {}

impl PartialEq<Vec<Need>> for Needs {
    fn eq(&self, other: &Vec<Need>) -> bool {
        self.len() == other.len()
            && self
                .iter()
                .eq(other.iter().map(|need| (&*need.name, need.at_least)))
    }
}

impl FromIterator<Need> for Needs {
    fn from_iter<I: IntoIterator<Item = Need>>(needs: I) -> Self {
        Self::raised(needs)
    }
}

impl From<Vec<Need>> for Needs {
    fn from(needs: Vec<Need>) -> Self {
        Self::raised(needs)
    }
}

impl<const N: usize> From<[Need; N]> for Needs {
    fn from(needs: [Need; N]) -> Self {
        Self::raised(needs)
    }
}

/// The name a FORWARD's walk is resolved on and the key's grant judged on (Approve): the member or
/// member group the request names (W_MEMBER), else the one member it pins (W_UPSTREAM). A pinned walk
/// reaches that member alone, so the grant judged is the member's own, never that of the registration
/// walk it belongs to (a name no grant of the member's kind states). Neither named: the configured
/// registration default.
#[must_use]
pub fn walk_selector<'a>(member: Option<&'a str>, upstream: Option<&'a str>) -> Option<&'a str> {
    member.or(upstream)
}

impl Wants {
    /// [`walk_selector`] of this FORWARD's wants.
    #[must_use]
    pub fn walk_selector(&self) -> Option<&str> {
        walk_selector(self.member.as_deref(), self.upstream.as_deref())
    }

    #[must_use]
    pub fn from_facts(facts: &[(u32, FactVal)]) -> Self {
        #[cfg(test)]
        FROM_FACTS_READS.with(|reads| reads.set(reads.get() + 1));
        let mut wants = Wants::default();
        for (key, value) in facts {
            match (*key, value) {
                (W_MEMBER, FactVal::Text(t)) => wants.member = Some(t.clone()),
                (W_STREAM, FactVal::U(n)) => wants.stream = *n != 0,
                (W_UPSTREAM, FactVal::Text(t)) => wants.upstream = Some(t.clone()),
                (W_SIGHT, FactVal::U(n)) => wants.sight = *n != 0,
                (W_PROVIDER, FactVal::Text(t)) => wants.provider = Some(t.clone()),
                (W_NEEDS, FactVal::Text(t)) => {
                    if let Some(need) = Need::read(t) {
                        wants.raise(need);
                    }
                }
                (W_STICKY, FactVal::Text(t)) if t.len() <= STICKY_KEY_MAX => {
                    wants.sticky = Some(t.clone());
                }
                _ => {}
            }
        }
        wants
    }

    /// Holds `need`: a name already needed holds the stricter of the two, a new name joins the needs.
    pub fn raise(&mut self, need: Need) {
        self.needs.raise(need);
    }
}

impl Need {
    /// One W_NEEDS text, `<want-key>=<decimal u64>`; `None` for any other shape.
    #[must_use]
    pub fn read(text: &str) -> Option<Self> {
        let (name, least) = text.split_once('=')?;
        if name.is_empty() || least.is_empty() || !least.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        Some(Self {
            name: name.into(),
            at_least: least.parse().ok()?,
        })
    }
}

/// One member the walk picked, as the plane's `Target` states it (operator vocabulary, never a plugin).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TargetIdentity {
    /// A declared registration uses the requesting plane's wire format and the request's own wire name.
    Registration,
    /// A registration with a resolved backend wire format keeps the request's wire name.
    RegistrationProtocol(Box<str>),
    /// A catalogued upstream always uses the wire format and wire name resolved in this generation's catalog.
    Catalog {
        wire_format: Box<str>,
        wire_name: Box<str>,
    },
}

/// The TGT_* flags of the `Target` core hands a plane for one pick: the target record's own, with
/// `TGT_CALLER_OWNED` stated by core alone, exactly when this attempt presents the caller's own
/// credential (the pick's `caller_owned`, read from the member's source; DESIGN-REFINE section 13). A target record never states it.
#[must_use]
pub fn target_flags(stated: u32, caller_owned: bool) -> u32 {
    let flags = stated & !TGT_CALLER_OWNED;
    if caller_owned {
        flags | TGT_CALLER_OWNED
    } else {
        flags
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    /// Exact member set and member returned by the admitted walk, before display-name conversion.
    pub member_set: Box<str>,
    pub qualified_member: Box<str>,
    pub identity: TargetIdentity,
    /// Frozen configured rate-resource label; descriptive data, never admission authority.
    pub resource: Option<Box<str>>,
    /// The configured upstream (member) name.
    pub upstream: Box<str>,
    /// The plane-owned provider keys as one canonical JSON object (`{}` when none).
    pub provider: Box<str>,
    pub base_path: Box<str>,
    /// TGT_* flags.
    pub flags: u32,
    /// The route's configured parameters.
    pub params: Vec<(Box<str>, Box<str>)>,
}

/// How many of a member's configured parameters one target lends from the call's own frame.
const PARAMS_INLINE: usize = 8;

impl Candidate {
    /// The walk this candidate came out of, exactly as the admitted walk named it: what a
    /// re-resolution of the same target is asked for beside [`Self::qualified_member`].
    #[must_use]
    pub fn walked(&self) -> &str {
        &self.member_set
    }

    /// Runs `f` over the [`TargetIn`] of attempt `attempt` (from 1) to this member.
    pub fn with_target<R>(
        &self,
        attempt: u32,
        wire_format: &str,
        wire_name: &str,
        f: impl FnOnce(&TargetIn<'_>) -> R,
    ) -> R {
        self.with_admission_target(attempt, wire_format, wire_name, &[], f)
    }

    pub(crate) fn with_admission_target<R>(
        &self,
        attempt: u32,
        wire_format: &str,
        wire_name: &str,
        admission: &[u8],
        f: impl FnOnce(&TargetIn<'_>) -> R,
    ) -> R {
        let (wire_format, wire_name) = match &self.identity {
            TargetIdentity::Registration => (wire_format, wire_name),
            TargetIdentity::RegistrationProtocol(word) => (word.as_ref(), wire_name),
            TargetIdentity::Catalog {
                wire_format,
                wire_name,
            } => (wire_format.as_ref(), wire_name.as_ref()),
        };
        // The params are lent in this call's frame; a member with more than `PARAMS_INLINE` spills to the heap.
        let mut params = smallvec::SmallVec::<[Pair<'_>; PARAMS_INLINE]>::new();
        params.extend(self.params.iter().map(|(k, v)| Pair {
            name: Str::new(k),
            value: Bytes::new(v.as_bytes()),
        }));
        f(&TargetIn {
            attempt,
            flags: self.flags,
            protocol: wire_format,
            member: wire_name,
            base_path: &self.base_path,
            upstream: &self.upstream,
            provider: &self.provider,
            params: &params,
            admission,
        })
    }
}

/// An attempt that failed this member: ATT_RETRY (another member may serve it) or ATT_HARD (this member is
/// down, a breaker input with `class`), with what the upstream asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Failure {
    pub verdict: u32,
    /// FC_* (§8.6).
    pub class: u32,
    pub retry_after_s: u64,
}

/// What a request's walk chose before its money is asked, by pricing lane: what its admission holds the
/// operator's estimate at on every spend budget ([`crate::governance::HoldAt`]).
#[derive(Clone, Debug, Default)]
pub enum RoutedHold {
    /// No member is known: nothing is held for money.
    #[default]
    Unrouted,
    /// The member the walk chose: it is dialled first.
    Member(std::sync::Arc<str>),
    /// The member is not known before the call: the walk's candidates, the dearest of which is held.
    Candidates(std::sync::Arc<[std::sync::Arc<str>]>),
}

impl RoutedHold {
    /// The hold as admission prices it.
    #[must_use]
    pub fn at(&self) -> crate::governance::HoldAt<'_> {
        match self {
            Self::Unrouted => crate::governance::HoldAt::Nowhere,
            Self::Member(lane) => crate::governance::HoldAt::Member(lane),
            Self::Candidates(lanes) => crate::governance::HoldAt::Dearest(lanes),
        }
    }
}

/// The member walk: candidates in the walk's order, and what each attempt taught it. The egress walk and its
/// breaker implement it.
pub trait Members: Send {
    fn request_walk(&self) -> Option<&super::request_admission::RequestWalk> {
        None
    }
    /// CHOOSE MEMBER, after the walk is selected and its hooks heard and before the money is asked: the member
    /// the walk dials first, by its pricing lane, so the admission holds at that member's price. A walk that
    /// cannot know its member before the call answers its candidates ([`Self::dearest`]), the default.
    fn choose(&mut self, wants: &Wants) -> impl Future<Output = RoutedHold> + Send {
        let hold = self.dearest(wants);
        async move { hold }
    }
    /// The walk's candidates by pricing lane, as the hooks are shown them ([`Self::hook_candidates`]):
    /// [`RoutedHold::Candidates`], or [`RoutedHold::Unrouted`] when it shows none.
    fn dearest(&mut self, wants: &Wants) -> RoutedHold {
        let mut lanes: Vec<std::sync::Arc<str>> = Vec::new();
        let shown = self.hook_candidates(
            wants,
            crate::hooks::RequestedSignals::default(),
            &mut |_, lane| lanes.push(std::sync::Arc::from(lane.as_str())),
        );
        if !shown || lanes.is_empty() {
            return RoutedHold::Unrouted;
        }
        RoutedHold::Candidates(std::sync::Arc::from(lanes))
    }
    fn select_request(
        &mut self,
        _receipt: &super::request_admission::RequestMemberSetReceipt,
        _wants: &Wants,
    ) -> bool {
        false
    }
    fn admit_request(&mut self, _request: &super::request_admission::AdmittedRequest) -> bool {
        false
    }
    /// Asked once the request's walk is selected ([`Self::select_request`]), before its money: whether the
    /// provider the request names (W_PROVIDER) serves no member of that walk. `true` = the request is refused
    /// there as a name no route serves, audited once, nothing billed (2A-sec W_PROVIDER ruling,
    /// 1A RULING (m)). Default: `false` (a walk with no candidates to show is confined by its own grants).
    fn provider_unserved(&mut self, _wants: &Wants) -> bool {
        false
    }
    fn hook_remaining(&self) -> Option<usize> {
        None
    }
    fn hook_failure(&self) -> Option<&str> {
        None
    }

    /// Inspect the same configured walk that will choose the first member: its candidates, each
    /// with its pricing lane, handed to `each` in member set order, read for the opt-in `signals` a
    /// hook declared. `false` = there is none to inspect.
    fn hook_candidates(
        &mut self,
        _wants: &Wants,
        _signals: crate::hooks::RequestedSignals,
        _each: &mut dyn FnMut(super::hooks::CandidateFacts, &busbar_contract::kept::Text),
    ) -> bool {
        false
    }
    fn hook_scope(&mut self, _wants: &Wants) -> Option<super::RoutedScope> {
        None
    }
    /// False means no enforcing constraint was installed; core must not dial.
    fn hook_constrain(&mut self, _wants: &Wants, _constraint: super::hooks::Constraint) -> bool {
        false
    }
    /// The next member to try, `None` when the walk is exhausted. `wants.upstream` pins one member. The pick is
    /// awaited on the session's task (the breaker's permit, the member set's terminal).
    fn next(&mut self, wants: &Wants) -> impl Future<Output = Option<Candidate>> + Send;
    /// The plane will not send to this member; it was never dialled.
    fn declined(&mut self, member: &Candidate);
    fn failed(&mut self, member: &Candidate, failure: &Failure);
    /// [`Self::failed`] for an attempt whose plane stated why, in its own words (the ATTEMPT's `reason`): the
    /// walk hands it to the breaker with the verdict, so a hard-down names its cause. Default: as `failed`.
    fn failed_stating(&mut self, member: &Candidate, failure: &Failure, reason: &str) {
        let _ = reason;
        self.failed(member, failure);
    }
    /// The plane classified the attempt in hand as failed, in its own words (`reason`), before the walk
    /// records it ([`Self::failed_stating`]): the verdict and reason are handed BY VALUE to the attempt's
    /// held reading, so a settle or drop of that attempt before the record still records them. Records
    /// nothing itself. Default: keeps nothing.
    fn classified(&mut self, member: &Candidate, failure: &Failure, reason: &str) {
        let _ = (member, failure, reason);
    }
    fn served(&mut self, member: &Candidate);
    /// The far end answered `member`'s handshake on an upgrade session (its client side takes messages).
    /// Committed, the rest of this attempt IS the session: every usage report its plane states from here
    /// is judged against the budgets, and published, while the relay runs, long before the walk records
    /// the member served. The unit's money (its lane and provider) follows this member from now, as
    /// [`Self::served`] has it follow the member of an ordinary answer, so no session report is priced on
    /// the instance's fee lane; a refused handshake's next member moves it again. Default: nothing.
    fn answered_session(&mut self, member: &Candidate) {
        let _ = member;
    }
    /// Once `next` answered `None`: how long the walk says the client should wait before asking again (the
    /// exhaustion's Retry-After, IF §12.3), in whole seconds. `None` = it states none (the default).
    fn retry_after(&self) -> Option<u32> {
        None
    }
    /// Once `next` answered `None` and no attempt of the walk sent a request: why the last did not, a
    /// `FACT_UNSENT` value (`busbar_plugin_sdk::fail::unsent`), which the exhausted piece names to the plane.
    /// `None` = an attempt left, or the walk states none (the default).
    fn unsent(&self) -> Option<u32> {
        None
    }
    /// Once `next` answered `None`: the refusal (an `R_*` code) the walk's own judgement of its members
    /// gives the unit, which the exhausted answer carries instead of "no route": `R_NOT_TRUSTED` when Verify
    /// refused every member in hand. `None` = the walk states none (the default).
    fn refusal(&self) -> Option<u32> {
        None
    }
    /// The attempt just made was refused for want of the caller's own connection to a caller-mode
    /// member's upstream (IF §12.12): the `RF_CONNECT_URL` core minted for the caller (empty = none could
    /// be). The exchange then fails with it ([`run_attempts`]). `None` = it was not (the default).
    fn connect_required(&self) -> Option<Box<str>> {
        None
    }
    /// IF §12.12 C4: once `next` answered `None`, the `RF_CONNECT_URL` minted with the walk's FIRST member
    /// challenge ([`Self::challenged`]; empty = none could be). `None` = no challenge was recorded (the default).
    fn challenge_url(&self) -> Option<Box<str>> {
        None
    }
    /// IF §12.12 C1-C4: the attempt just made failed FC_AUTH and its member stated `challenge`
    /// (F_MEMBER_REFUSAL). Handed on before the walk records the failure: the member's binding alone settles
    /// it (a STYLE_CALLER | STYLE_CHALLENGE member; any other ignores it, C6), and the walk continues by its own
    /// verdict. Default: nothing.
    fn challenged(
        &mut self,
        member: &Candidate,
        challenge: &str,
    ) -> impl Future<Output = ()> + Send {
        let _ = (member, challenge);
        async {}
    }
    /// Once `next` answered `None`: the carrier of the last attempt, a Caller-source member whose carrier held no
    /// key (CALLER-KEY rule 7), which the exhausted 401 names. `None` = it was not (the default).
    fn caller_carrier(&self) -> Option<Box<str>> {
        None
    }
}

/// The far end's reply to an exchange, whole.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpReply {
    pub status: u16,
    pub headers: HeadFields,
    pub body: Vec<u8>,
}

/// The exchange could not be sent, or no reply came.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SendFailed;

/// One piece of a reply after its head.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Chunk {
    /// Body bytes, as the far end delivered them.
    Body(Vec<u8>),
    /// The far end's fields after its body, as the transport's field block.
    Trailers(Vec<u8>),
}

/// The rest of a reply being read.
pub trait UpChunks: Send {
    /// The downstream sink accepted the first response items for this attempt.
    fn response_released(&mut self) {}

    /// The next piece; `Ok(None)` = the reply ended. `Err` = it was cut (a failed connection, an expired
    /// deadline). Awaited on the session's task.
    fn next(&mut self) -> impl Future<Output = Result<Option<Chunk>, SendFailed>> + Send;

    /// The next message piece of a far end that answered a framed handshake with 101 (the relay's read,
    /// [`super::port_duplex`]); `Ok(None)` = the far end closed. Cancel-safe: dropped while it waits, it has
    /// taken nothing. A carrier with no messages (the default) hands each body chunk up as one binary message.
    fn next_message(
        &mut self,
    ) -> impl Future<Output = Result<Option<super::port_duplex::UpMessage>, SendFailed>> + Send
    {
        async move {
            loop {
                match self.next().await? {
                    Some(Chunk::Body(bytes)) => {
                        return Ok(Some(super::port_duplex::UpMessage {
                            flags: busbar_plugin_sdk::plane::MSG_BINARY
                                | busbar_plugin_sdk::plane::MSG_FIN,
                            bytes,
                        }));
                    }
                    Some(Chunk::Trailers(_)) => {}
                    None => return Ok(None),
                }
            }
        }
    }

    /// Whether the request body may still be written after the response ends.
    fn open_request_body(&self) -> bool {
        false
    }

    /// One whole message for the far end (`flags`: `MSG_TEXT` or `MSG_BINARY`, with `MSG_FIN`), written
    /// before this returns. `false` = it could not be written: the far end is gone. A carrier with no
    /// messages (the default) writes none.
    fn write_message(&mut self, flags: u32, bytes: Vec<u8>) -> impl Future<Output = bool> + Send {
        let _ = (flags, bytes);
        std::future::ready(false)
    }

    /// The engine closes the far end's side of a message session (its close frame goes out). `orderly` = the
    /// plane ended it (UP_END): only then is an open request body ended; every other close (UP_CUT, FINISH,
    /// the caller gone, an error, a budget or ceiling cut) shuts it unended. Nothing is written after it.
    /// `true` = the far end's answer is still read (an open body whose end went out: only the request half
    /// is closed); `false` = nothing is read after it either (the default).
    fn close(&mut self, orderly: bool) -> impl Future<Output = bool> + Send {
        let _ = orderly;
        std::future::ready(false)
    }

    /// The code the far end closed its side of a message session with, as its transport stated it
    /// (`PollConns::close_code`), once a read answered `Err`. `None` = it stated none (a dropped
    /// connection, a deadline, a write that was not taken), or the carrier has no messages (the default).
    /// The number is the far end's, not judged: the relay writes it to the caller only where
    /// [`super::port_duplex::caller_close_code`] allows.
    fn close_code(&self) -> Option<u32> {
        None
    }

    /// Once a read or a write failed: core itself ended the exchange, not the far end. Default: never.
    fn own_fault(&self) -> bool {
        false
    }

    /// The messages the `upstream` answer wrote for the far end before it answered (UP_MSG beside the
    /// handshake head): the relay writes them first, after the 101.
    fn take_queued(&mut self) -> Vec<(u32, Vec<u8>)> {
        Vec::new()
    }
}

/// A reply whose head has arrived and whose rest (`R`, the carrier's own reader) is read piece by piece, so a
/// streamed reply reaches the plane (and through it the client) as it is produced instead of joined into one body.
pub struct UpOpen<R> {
    pub status: u16,
    pub headers: HeadFields,
    pub rest: R,
}

/// A whole body as a stream of at most one chunk: the reader of a carrier that answers whole replies.
pub struct Whole(Option<Vec<u8>>);

impl UpChunks for Whole {
    fn next(&mut self) -> impl Future<Output = Result<Option<Chunk>, SendFailed>> + Send {
        std::future::ready(Ok(self.0.take().filter(|b| !b.is_empty()).map(Chunk::Body)))
    }
}

impl UpReply {
    /// This whole reply as an open one whose rest is its body.
    #[must_use]
    pub fn opened(self) -> UpOpen<Whole> {
        UpOpen {
            status: self.status,
            headers: self.headers,
            rest: Whole(Some(self.body)),
        }
    }
}

/// The carrier: core adds the host, the carrier's defaults and the credential and sends the exchange.
pub trait UpSend: Send {
    /// How this carrier reads the rest of a reply it opened.
    type Rest<'a>: UpChunks + 'a
    where
        Self: 'a;

    /// The reply's head and a reader for the rest, awaited on the session's task.
    fn open<'a>(
        &'a mut self,
        member: &'a Candidate,
        exchange: UpExchange,
    ) -> impl Future<Output = Result<UpOpen<Self::Rest<'a>>, SendFailed>> + Send + 'a;

    /// A further exchange of the attempt in hand (UP_NEW: the call a look cleared), sent to `member` once the reply
    /// to the exchange before it has ended and the plane went on from it: that exchange is judged answered, and this
    /// one is a fresh admitted dispatch on the same member (`FarEnd::followup`), never a replay of the first. The
    /// default carrier continues no exchange: the walk fails the member over.
    fn follow<'a>(
        &'a mut self,
        member: &'a Candidate,
        exchange: UpExchange,
    ) -> impl Future<Output = Result<UpOpen<Self::Rest<'a>>, SendFailed>> + Send + 'a {
        let _ = (member, exchange);
        std::future::ready(Err(SendFailed))
    }

    /// The carrier's own reading of the reply it last opened, by the request path's table: a probe's finding
    /// where the plane states no reading of the answer ([`probe_member`]). `None` (the default) = it keeps none.
    fn reading(&self) -> Option<Outcome> {
        None
    }
}

/// How the walk ended.
#[derive(Debug)]
pub enum Attempted {
    /// A member served: what the client sees so far (nothing when a [`ClientSink`](super::port_session::ClientSink)
    /// took it as it came), and the verdict that said so (`None` = implied ATT_OK).
    Served {
        client: Vec<ToClient>,
        member: Box<str>,
        attempts: u32,
        attempt: Option<AttemptItem>,
        /// The member that served, as the walk picked it: a held session sends the exchanges its plane opens
        /// after the walk to it ([`super::port_carrier::Follow`]).
        target: Box<Candidate>,
        /// The last wake time the plane asked for in an answer to the served reply (WAKE_AT; an upgrade
        /// session's goes to its relay instead): the session's, as one stated in any other answer is.
        wake_at: Option<u64>,
    },
    /// No member is left.
    Exhausted { attempts: u32, local_quota: bool },
    /// Core failed the exchange before anything was sent, for want of the caller's own connection to a
    /// caller-mode member's upstream (`piece(FROM_UPSTREAM, 0, P_ERROR, REFUSAL R_CONNECT_REQUIRED,
    /// RF_CONNECT_URL)`, IF §12.12), and the plane answered the client with it: what the client sees so far.
    /// No member served and nothing is billed to one.
    Refused {
        client: Vec<ToClient>,
        attempts: u32,
    },
    /// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md section 3, request/response): a member served and the unit's
    /// output gates refused what it answered. Nothing of the answer reaches the client; the refusal is the
    /// unit's answer, rendered by its plane in the caller's wire format, and the money is settled as served
    /// (the upstream cost was incurred).
    Blocked {
        refusal: crate::refusal::ClientRefusal,
        member: Box<str>,
        attempts: u32,
    },
}

/// The reply's head as the piece it is fed in: H_STATUS, PAIR*.
pub(super) fn head_piece(status: u16, headers: &HeadFields) -> Result<Reply, SessionError> {
    let mut head = Reply::new();
    encode_upstream_head(&mut head, status, &[], None, None).map_err(|_| SessionError::Encode)?;
    for (name, value) in headers.iter() {
        if let Some(name) = std::str::from_utf8(name).ok().filter(|n| !n.is_empty()) {
            head.put_pair(records::tag::PAIR, name, value)
                .map_err(|_| SessionError::Encode)?;
        }
    }
    Ok(head)
}

/// The far end's trailing fields as the PAIR* a TRAILERS piece carries.
pub(super) fn trailer_piece(block: &[u8]) -> Result<Reply, SessionError> {
    let mut out = Reply::new();
    for (name, value) in lines(block) {
        if let Some(name) = std::str::from_utf8(name).ok().filter(|n| !n.is_empty()) {
            out.put_pair(records::tag::PAIR, name, value)
                .map_err(|_| SessionError::Encode)?;
        }
    }
    Ok(out)
}

/// What feeding a reply produced.
#[derive(Default)]
struct Fed {
    /// Client items not yet handed to a sink (all of them without one).
    client: Vec<ToClient>,
    attempt: Option<AttemptItem>,
    /// The client's response has begun: the plane wrote an item for it.
    began: bool,
    /// The reply was cut before the client's response began: nothing reached the plane's decision, the member
    /// failed over.
    broken: bool,
    /// The client went away; the rest of the reply is let go.
    gone: bool,
    /// What the answers asked of a message exchange (an upgrade session's; empty for every other).
    asked: super::port_duplex::Asked,
    /// The last WAKE_AT the answers stated, on every session but an upgrade one (its relay takes it, in
    /// `asked`): a held session's wake (a placed call's checkpoint wake, asked as it accepts the
    /// provider's answer) is handed to the session after the walk ([`Attempted::Served`]).
    wake_at: Option<u64>,
    /// The needs the answers stated beside their verdict (W_NEEDS): raised for the later members when the
    /// attempt failed in a way that continues the walk (ATT_RETRY or ATT_HARD, whatever its class).
    needs: Vec<Need>,
    /// The member's challenge the answers stated (F_MEMBER_REFUSAL, plane revision 4): read by the walk only
    /// when the attempt failed FC_AUTH (IF §12.12 C1-C6), and only for a STYLE_CHALLENGE caller-mode member.
    challenge: Option<Box<str>>,
    /// The exchange the replies being fed answer (0 for the attempt's first).
    on: u32,
    /// The exchanges the answers opened beyond exchange 0 (UP_NEW), in the order they began: each is sent
    /// once the reply in hand has ended, and its reply is fed on its own id.
    follow: std::collections::VecDeque<UpExchange>,
    /// OUTPUT-GATE: the window of client items held for the unit's output gates ([`screened`]).
    window: OutputWindow,
    /// OUTPUT-GATE: the unit's output gates refused a window before any was released ([`screen`]): what
    /// was held was dropped and the far end is read no further. The walk answers the client with this
    /// refusal as the unit's answer ([`Attempted::Blocked`]).
    blocked: Option<crate::refusal::ClientRefusal>,
    /// F4 (plane revision 4, owner ruling R6.15 (ii)): an answer stated F_ASK_PENDING (its client output is an ask
    /// the caller must answer): the window it is held in is due at once ([`screened`]), cut not ended. Set by
    /// [`ask_pending`], cleared when the window is cut, so a later answer without the word is held as before.
    ask_due: bool,
}

/// F4: one answer's `facts` stating F_ASK_PENDING 1 mark `fed`'s held window due ([`Fed::ask_due`]). The SDK walk
/// admits the word only from a revision 4 image, once, beside client output in a piece answer; 0 is absent.
fn ask_pending(fed: &mut Fed, facts: &[(u32, FactVal)]) {
    fed.ask_due |= facts
        .iter()
        .any(|(key, value)| *key == F_ASK_PENDING && matches!(value, FactVal::U(1)));
}

fn failing(attempt: Option<&AttemptItem>) -> bool {
    attempt.is_some_and(|a| matches!(a.verdict, ATT_RETRY | ATT_HARD))
}

/// Every AUDIT row `answer` states (the plane's, and core's own: a rounded usage, `port_session`) on the
/// session's books, once: the one place a walk's answers are booked.
fn book(books: &dyn Books, answer: &super::port_session::Answer) {
    for row in &answer.audits {
        books.audit(row);
    }
}

/// What one answer on the reply gives the attempt: its client items, its needs, its verdict, its AUDIT rows
/// (booked on `books`), and (an upgrade session's) what it asks of the message exchange.
fn take<K: Calls + ?Sized>(
    task: &Task<'_, K>,
    fed: &mut Fed,
    mut answer: super::port_session::Answer,
    books: &dyn Books,
) {
    // Booked once, here, before anything else reads the answer (as `port_serve::absorb` books a request
    // answer's): an upgrade session's relay is handed none of them to book again.
    book(books, &answer);
    answer.audits.clear();
    if task.carries_messages() {
        // An upgrade session: what the answer asks of its message exchange is kept for the relay.
        fed.asked.take(&mut answer);
    } else if answer.wake_at.is_some() {
        // HELD-CUT: kept for the held session after the walk, as `port_serve::absorb` keeps a request
        // answer's: dropped here, a call's checkpoint wake never comes and its running usage is never judged.
        fed.wake_at = answer.wake_at;
    }
    ask_pending(fed, &answer.facts);
    fed.client.extend(answer.client);
    fed.follow.extend(
        answer
            .exchanges
            .drain(..)
            .filter(|exchange| exchange.id != 0),
    );
    fed.needs.extend(
        answer
            .facts
            .iter()
            .filter_map(|(key, value)| match (*key, value) {
                (W_NEEDS, FactVal::Text(text)) => Need::read(text),
                _ => None,
            }),
    );
    if let Some((_, FactVal::Text(text))) = answer
        .facts
        .iter()
        .find(|(key, _)| *key == F_MEMBER_REFUSAL)
    {
        fed.challenge = Some(text.clone());
    }
    if answer.attempt.is_some() {
        fed.attempt = answer.attempt;
    }
    if let Some((content_type, bytes)) = answer.output {
        fed.window.state(content_type, bytes);
    }
    if answer.unread {
        fed.window.said_unread();
    }
}

/// OUTPUT-GATE (pm/OUTPUT-GATE-DESIGN.md section 3): a unit whose selection holds an output gate keeps the
/// answered attempt's client items until its window is full (the smallest `output_window_bytes` of its gates,
/// in client bytes), their END, or (`ended`) the attempt is served without one; it then hands them on only
/// once its output gates allowed the window's output document. A whole answer is one window. `Ok(false)` =
/// still held. A refusal is `Err` ([`screen`] answers it); what an earlier window released stays released. A
/// unit without an output gate holds nothing.
async fn screened(fed: &mut Fed, effects: &dyn Effects, ended: bool) -> Result<bool, SessionError> {
    if fed.window.ended || !effects.screens_output() {
        return Ok(true);
    }
    // OUTPUT-GATE-SESSIONS: the plane switched an upgrade request's session to its message exchange. The
    // commit (the 101, its headers) has no END to wait for: it goes on now, its content (if any) screened as
    // one window, and the relay screens every later message as it is stated (port_duplex).
    if fed.asked.switched && effects.client().and_then(|sink| sink.messages()).is_some() {
        if fed.client.iter().any(super::port_session::content) {
            effects.screen_output(fed.window.cut(false)).await?;
        }
        return Ok(true);
    }
    let end = ended || matches!(fed.client.last(), Some(ToClient::End));
    // F4: a window holding an ask the caller must answer is due at once (cut, not ended): held to a full window,
    // the far end would wait for an answer the caller never saw.
    if !end && !fed.ask_due && fed.window.held(&fed.client) < effects.output_window() {
        return Ok(false);
    }
    fed.ask_due = false;
    fed.window.screen(effects, end).await?;
    Ok(true)
}

/// What screening the held client items came to ([`screen`]).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Screen {
    /// Still held: the window is not full.
    Held,
    /// Allowed (or nothing screens this unit): the held items go on.
    Open,
    /// Refused after an earlier window went to the client: the held items were dropped and the client items
    /// are now the plane's error event in the caller's wire format, which ends the stream.
    Ended,
    /// Refused before any window went to the client: the held items were dropped and the refusal
    /// (`Fed::blocked`) is the unit's answer ([`Attempted::Blocked`]); the far end is read no further.
    Blocked,
}

/// [`screened`], and a window refused after an earlier one was released (pm/OUTPUT-GATE-DESIGN.md section 3,
/// streamed text): the client has the response's head, so the refusal cannot be a fresh response. Its held
/// items are dropped and the plane is told the refusal as one REFUSAL on `piece(FROM_UPSTREAM, P_ERROR)`, as
/// for a reply cut after the response began; the plane renders it in-stream and ends the stream. A refusal
/// before anything was released (pm/OUTPUT-GATE-DESIGN.md section 3, request/response) drops what is held, is
/// kept as `fed.blocked` and the far end is read no further: the walk answers the client with it as a whole
/// response in its wire format, after money (the unit was admitted and its upstream answered), never as a refusal
/// before money.
async fn screen<K: Calls + ?Sized>(
    task: &mut Task<'_, K>,
    fed: &mut Fed,
    resolver: Option<&Resolver<'_>>,
    books: &dyn Books,
    effects: &dyn Effects,
    ended: bool,
) -> Result<Screen, SessionError> {
    let refusal = match screened(fed, effects, ended).await {
        Ok(true) => return Ok(Screen::Open),
        Ok(false) => return Ok(Screen::Held),
        Err(SessionError::HookRefused(refusal)) => refusal,
        Err(error) => return Err(error),
    };
    // The held END goes with the dropped items: the client never had it, so the plane's rendering
    // below ends the response.
    if fed.client.iter().any(|item| matches!(item, ToClient::End)) {
        task.end_withheld();
    }
    fed.client.clear();
    fed.window.ended = true;
    fed.window.refused = true;
    if !fed.window.released {
        fed.blocked = Some(refusal);
        return Ok(Screen::Blocked);
    }
    let mut bytes = Reply::new();
    encode_refusal(&mut bytes, refusal.status, refusal.code, &refusal.text)
        .map_err(|_| SessionError::Encode)?;
    let answer = task.piece(FROM_UPSTREAM, fed.on, P_ERROR, bytes.as_bytes(), effects)?;
    answered(task, fed, answer, resolver, books, effects).await?;
    Ok(Screen::Ended)
}

/// Takes a piece's answer into `fed`: the intents it states resolved through `resolver` first, every answer
/// they provoke taken as the piece's own; `None` (a probe: no caller, no records host) leaves them unresolved.
async fn answered<K: Calls + ?Sized>(
    task: &mut Task<'_, K>,
    fed: &mut Fed,
    mut answer: super::port_session::Answer,
    resolver: Option<&Resolver<'_>>,
    books: &dyn Books,
    effects: &dyn Effects,
) -> Result<(), SessionError> {
    match resolver {
        Some(resolver) if !answer.intents.is_empty() => {
            let mut answers = task.lend_answers();
            task.resolve(answer, &mut answers, resolver, effects)
                .await?;
            for answer in answers.drain(..) {
                take(task, fed, answer, books);
            }
            task.hand_back_answers(answers);
        }
        _ => {
            // Unresolved (a probe's): EMITs held behind its writes are settled now as not written.
            task.emits
                .after_writes(answer.emit_ticket(), false, effects);
            take(task, fed, answer, books);
        }
    }
    Ok(())
}

/// One `piece(FROM_UPSTREAM)`. `false` = stop reading: a failing verdict, the client went away, or an output
/// gate refused the stream in the wire format ([`screen`]). The intents its answer states are resolved through
/// `resolver` before the reply goes on ([`answered`]).
async fn step<K: Calls + ?Sized>(
    task: &mut Task<'_, K>,
    fed: &mut Fed,
    flags: u32,
    bytes: &[u8],
    resolver: Option<&Resolver<'_>>,
    books: &dyn Books,
    effects: &dyn Effects,
    released: impl FnOnce() + Send,
) -> Result<bool, SessionError> {
    let answer = task.piece(FROM_UPSTREAM, fed.on, flags, bytes, effects)?;
    answered(task, fed, answer, resolver, books, effects).await?;
    if failing(fed.attempt.as_ref()) {
        return Ok(false);
    }
    // An item for the client means the plane decided (the attempt rule: it writes the response or it fails the
    // attempt with nothing for the client), so it goes out at once when a sink takes it.
    fed.began |= !fed.client.is_empty();
    effects.observed_usage(task.usage());
    let screening = screen(task, fed, resolver, books, effects, false).await?;
    match screening {
        Screen::Held => return Ok(true),
        // Refused before anything went out: nothing is handed on and the far end is read no further, so the
        // money is the usage observed so far.
        Screen::Blocked => return Ok(false),
        Screen::Open | Screen::Ended => {}
    }
    let releasing = effects.client().is_some() && !fed.client.is_empty();
    if !hand_out(effects, &mut fed.client).await {
        fed.gone = true;
        return Ok(false);
    }
    if releasing && !fed.window.released {
        released();
    }
    fed.window.released |= releasing;
    fed.window.handed(&fed.client);
    Ok(screening == Screen::Open)
}

/// Feeds the reply to exchange 0 as `piece(FROM_UPSTREAM)`: HEAD, then BODY and TRAILERS as they arrive, END.
/// Stops at the first failing verdict. A reply cut after the client's response began is `P_ERROR` (one REFUSAL
/// to render in-stream); cut before, the member fails over.
async fn feed<K: Calls + ?Sized, R: UpChunks>(
    task: &mut Task<'_, K>,
    reply: UpOpen<R>,
    resolver: Option<&Resolver<'_>>,
    books: &dyn Books,
    effects: &dyn Effects,
) -> Result<Fed, SessionError> {
    // A probe is its own walk: it reads its client side's cut once, here, as the walk does.
    let cut = client_cut(effects);
    feed_on(
        task,
        reply,
        Fed::default(),
        cut.as_ref(),
        resolver,
        books,
        effects,
    )
    .await
}

/// [`feed`] for the reply to exchange `fed.on`: its answers are added to what `fed` already holds.
/// `cut` is the walk's own read of the client side's core-decided end ([`client_cut`]): decided once
/// per request and passed down, never read again here.
async fn feed_on<K: Calls + ?Sized, R: UpChunks>(
    task: &mut Task<'_, K>,
    mut reply: UpOpen<R>,
    mut fed: Fed,
    cut: Option<&tokio_util::sync::CancellationToken>,
    resolver: Option<&Resolver<'_>>,
    books: &dyn Books,
    effects: &dyn Effects,
) -> Result<Fed, SessionError> {
    let head = head_piece(reply.status, &reply.headers)?;
    // An upgrade request's session (its client side takes messages): a 101 for the caller in the answer to
    // the far end's handshake answer commits the session to the relay.
    let caller = effects.client().and_then(|sink| sink.messages());
    if !step(
        task,
        &mut fed,
        P_HEAD,
        head.as_bytes(),
        resolver,
        books,
        effects,
        || reply.rest.response_released(),
    )
    .await?
    {
        // A failing verdict (the far end refused the handshake: the walk moves on), or the caller went
        // away as its 101 was handed over. Nothing was relayed; the far end is closed by its drop.
        return Ok(fed);
    }
    if let (Some(caller), true) = (caller, fed.asked.switched) {
        // The caller has its 101 (handed out by the step above): the rest of this attempt is the session.
        let asked = std::mem::take(&mut fed.asked);
        let relayed =
            super::port_duplex::relay(task, &mut reply.rest, caller, asked, effects, Some(books))
                .await?;
        fed.began = true;
        fed.gone = relayed.gone;
        return Ok(fed);
    }
    // A committed upgrade handles the cut in the relay, where its last message can be written.
    within_budget(effects)?;
    // The client side's core-decided end (its key revoked, disabled, rotated or expired, a drain):
    // a far end that holds its reply open is let go at the cut, as for a client gone, and not only
    // when it next speaks; the unit then settles once, billed what its plane stated before it.
    loop {
        let next = tokio::select! {
            biased;
            ending = super::port_session::core_ending(effects) => {
                reply.rest.close(false).await;
                if let Some(last) = task.ending_with_drain(ending.reason, ending.remaining, effects) {
                    answered(task, &mut fed, last, resolver, books, effects).await?;
                    effects.observed_usage(task.usage());
                    let screening = screen(task, &mut fed, resolver, books, effects, true).await?;
                    if matches!(screening, Screen::Open | Screen::Ended) {
                        hand_out(effects, &mut fed.client).await;
                    }
                }
                fed.gone = true;
                return Ok(fed);
            }
            () = cut_fired(cut) => {
                fed.gone = true;
                return Ok(fed);
            }
            next = reply.rest.next() => next,
        };
        match next {
            Ok(Some(Chunk::Body(bytes))) => {
                if !bytes.is_empty()
                    && !step(
                        task,
                        &mut fed,
                        P_BODY,
                        &bytes,
                        resolver,
                        books,
                        effects,
                        || reply.rest.response_released(),
                    )
                    .await?
                {
                    return Ok(fed);
                }
                within_budget(effects)?;
            }
            Ok(Some(Chunk::Trailers(block))) => {
                let bytes = trailer_piece(&block)?;
                if !step(
                    task,
                    &mut fed,
                    P_TRAILERS,
                    bytes.as_bytes(),
                    resolver,
                    books,
                    effects,
                    || reply.rest.response_released(),
                )
                .await?
                {
                    return Ok(fed);
                }
                within_budget(effects)?;
            }
            Ok(None) => {
                step(task, &mut fed, P_END, &[], resolver, books, effects, || {
                    reply.rest.response_released()
                })
                .await?;
                return Ok(fed);
            }
            Err(SendFailed) => {
                if fed.began {
                    let mut refusal = Reply::new();
                    encode_refusal(
                        &mut refusal,
                        502,
                        R_NO_ROUTE,
                        "the upstream failed before its reply ended",
                    )
                    .map_err(|_| SessionError::Encode)?;
                    step(
                        task,
                        &mut fed,
                        P_ERROR,
                        refusal.as_bytes(),
                        resolver,
                        books,
                        effects,
                        || reply.rest.response_released(),
                    )
                    .await?;
                } else {
                    fed.broken = true;
                }
                return Ok(fed);
            }
        }
    }
}

/// The client side's core-decided end ([`ClientSink::cut`]), where it has one: read once per request,
/// by the walk (or the probe) that owns it, and passed down to every wait on a far end.
fn client_cut(effects: &dyn Effects) -> Option<tokio_util::sync::CancellationToken> {
    effects
        .client()
        .and_then(|sink: &dyn ClientSink| sink.cut())
}

/// Resolves once `cut` fires; never where there is none. Every wait of a walk on a far end races it,
/// so a far end that holds its reply (or its reply's head) is let go at the cut, as for a client gone.
pub(super) async fn cut_fired(cut: Option<&tokio_util::sync::CancellationToken>) {
    match cut {
        Some(cut) => cut.cancelled().await,
        None => std::future::pending().await,
    }
}

/// The exchange in hand failed for want of the caller's own connection (IF §12.12): the plane is told
/// `piece(FROM_UPSTREAM, 0, P_ERROR)` with one REFUSAL `R_CONNECT_REQUIRED` and, when core minted one, the
/// `RF_CONNECT_URL` where the caller consents. `Some` = the plane answered the client with it (what is left
/// to hand out); `None` = it failed the attempt instead, and the walk moves on.
async fn connect_refused<K: Calls + ?Sized>(
    task: &mut Task<'_, K>,
    url: &str,
    resolver: &Resolver<'_>,
    books: &dyn Books,
    effects: &dyn Effects,
) -> Result<Option<Vec<ToClient>>, SessionError> {
    let refusal = crate::refusal::ClientRefusal {
        status: 403,
        code: R_CONNECT_REQUIRED,
        text: std::borrow::Cow::Borrowed("a connection to the upstream is required"),
    };
    let mut bytes = Reply::new();
    crate::connections::connect_required(&mut bytes, &refusal, url)
        .map_err(|_| SessionError::Encode)?;
    let mut fed = Fed::default();
    step(
        task,
        &mut fed,
        P_ERROR,
        bytes.as_bytes(),
        Some(resolver),
        books,
        effects,
        || {},
    )
    .await?;
    let answered = fed.began || !fed.client.is_empty() || fed.gone;
    Ok((answered && !failing(fed.attempt.as_ref())).then_some(fed.client))
}

/// Whether `exchange` is a datagram leg (CARRIER_DATAGRAM, §12.13): dialled through the media rendezvous, never a
/// far-end request (it never reaches the carrier's `open` or `follow`).
pub(super) fn datagram_leg(exchange: &UpExchange) -> bool {
    exchange.carrier == busbar_plugin_sdk::plane::CARRIER_DATAGRAM
}

/// Dials the datagram leg `exchange` ([`Resolver::dial`]: its PAIR* the opening, the dialled bridge held under its
/// id) and hands the plane the outcome, `piece(FROM_CORE, exchange, P_RENDEZVOUS | P_RV_FAILED)`: the plane's
/// answer to it, unresolved. `cut` is the walk's one cut ([`client_cut`], read once by the walk; `None` where
/// there is no walk cut): the dial is raced against it.
pub(super) async fn dial_leg<K: Calls + ?Sized>(
    task: &mut Task<'_, K>,
    exchange: &UpExchange,
    cut: Option<&tokio_util::sync::CancellationToken>,
    resolver: &Resolver<'_>,
    effects: &dyn Effects,
) -> Result<super::port_session::Answer, SessionError> {
    // ADMITTED-UNIT c4 (reviewer 1, 07:18): the carrier's dial (bounded only by its own timeout) is
    // awaited against the walk's cut, as the open's wait is, so a unit cut while its leg is dialled
    // holds neither money nor place until the carrier gives up: the dial is dropped (nothing is held
    // under the exchange) and the session ends at the cut, settled once by its owner.
    // GEMLEAK c1: every datagram dial reaches the far end: a run the session opened is never closed unsent.
    resolver.reached();
    let piece = tokio::select! {
        biased;
        () = cut_fired(cut) => return Err(SessionError::Cut),
        piece = resolver.dial(&mut task.held, exchange.id, &exchange.headers) => piece,
    };
    task.piece(
        busbar_plugin_sdk::plane::FROM_CORE,
        piece.exchange,
        piece.flags,
        piece.bytes.as_bytes(),
        effects,
    )
}

fn exchange_zero(exchanges: Vec<UpExchange>) -> Result<UpExchange, SessionError> {
    exchanges
        .into_iter()
        .find(|e| e.id == 0)
        .ok_or(SessionError::Violation(Violation::MissingExchange))
}

/// Tells the session's client side the walk's route step ([`ClientSink::routed`](super::port_session::ClientSink::routed)),
/// when it has one: a collected reply has no client side to tell.
fn routed(effects: &dyn Effects, member: Option<&str>) {
    if let Some(sink) = effects.client() {
        sink.routed(member);
    }
}

/// Whether a session's attempt walk may run. `data` is `None` for a session with no native DATA
/// unit, else whether that unit carries a resource selection. The borrowed sender cannot own a
/// selection's transport reservation, so a DATA unit with a selection is not walked; a DATA unit
/// with no selection (its route selects nothing) runs the ordinary walk: its money is the ordinary
/// unit its pending admission committed.
pub(crate) fn attempts_driven(data: Option<bool>) -> bool {
    data != Some(true)
}

/// The attempt walk of one forwarded session (§8.6, §12.3). `resolver` is the session's own: the intents the
/// plane states while it reads a reply are resolved in the caller's scope, as its other answers' are. `books`
/// are the session's: every AUDIT row an answer of the walk states is written there, once ([`take`]).
pub async fn run_attempts<K: Calls + ?Sized, M: Members + ?Sized, S: UpSend>(
    task: &mut Task<'_, K>,
    wants: &Wants,
    wire_format: &str,
    wire_name: &str,
    members: &mut M,
    send: &mut S,
    resolver: &Resolver<'_>,
    effects: &dyn Effects,
    books: &dyn Books,
) -> Result<Attempted, SessionError> {
    if !attempts_driven(task.data().map(|data| data.selected().is_some())) {
        return Err(SessionError::NotDriven);
    }
    // An upgrade request's session (its client side takes messages, §12.27): from its first attempt on the
    // plane's answers may carry messages for the far end and, once it commits, for the caller. The unit and
    // its money were admitted before this walk began, exactly as for any forwarded request.
    let message_session = effects.client().and_then(|sink| sink.messages()).is_some();
    if message_session {
        task.message_session();
    }
    let mut attempts = 0_u32;
    // The wants the later members are walked under, once a walk-continuing failure raised a need.
    let mut raised: Option<Wants> = None;
    // The client side's core-decided end: a far end the walk waits on for its reply is let go at it.
    let cut = client_cut(effects);
    routed(effects, None);
    'attempts: loop {
        let Some(member) = members.next(raised.as_ref().unwrap_or(wants)).await else {
            return Ok(Attempted::Exhausted {
                attempts,
                local_quota: false,
            });
        };
        // The request's money follows the member: re-held at its price before it is asked. A hold that does
        // not fit ends the walk with the budget's refusal; the member is never dialled.
        if effects
            .admission()
            .is_some_and(|pending| !pending.rehold(&member.qualified_member))
        {
            members.declined(&member);
            return Ok(Attempted::Exhausted {
                attempts,
                local_quota: false,
            });
        }
        attempts += 1;
        effects.routing(
            attempts,
            &member.upstream,
            members.hook_remaining(),
            members.hook_failure(),
        );
        let unsent = Failure {
            verdict: ATT_RETRY,
            class: FC_SERVER,
            retry_after_s: 0,
        };
        let mut fed = 'sent: {
            let answer = member.with_target(attempts, wire_format, wire_name, |t| {
                task.upstream(t, effects)
            })?;
            book(books, &answer);
            if answer
                .attempt
                .as_ref()
                .is_some_and(|a| a.verdict == ATT_DECLINE)
            {
                members.declined(&member);
                continue 'attempts;
            }
            let exchange = exchange_zero(answer.exchanges)?;
            // The attempt's exchange 0 a datagram leg (§12.13): it is dialled through the media rendezvous, never
            // sent to the far end. The plane is handed its outcome and the first exchange its answer opens (the
            // call that carries the local offer) is the attempt's send; none = nothing goes to the far end.
            let (exchange, mut fed) = if datagram_leg(&exchange) {
                let answer = dial_leg(task, &exchange, cut.as_ref(), resolver, effects).await?;
                let mut fed = Fed::default();
                answered(task, &mut fed, answer, Some(resolver), books, effects).await?;
                let next = fed.follow.pop_front();
                if let Some(next) = next.as_ref() {
                    fed.on = next.id;
                }
                (next, fed)
            } else {
                (Some(exchange), Fed::default())
            };
            let Some(exchange) = exchange.filter(|exchange| !datagram_leg(exchange)) else {
                // Nothing for the far end: the plane answered the dial alone (a refused call, a failing verdict).
                fed.began |= !fed.client.is_empty();
                break 'sent fed;
            };
            effects.dialled();
            // GEMLEAK: the create may reach the far end now: a run it opened is never closed unsent.
            resolver.reached();
            // ADMITTED-UNIT: the far end's reply is awaited against the cut, so a unit cut
            // before its far end answered (its preparation dropped, its request ended) is not
            // held until that far end next speaks: the far end is let go (the open is dropped)
            // and the session ends at the cut, settled by its owner. The open's result is
            // matched where it is produced, so no binding of it (its reply borrows `send`)
            // outlives this statement into the follow exchanges below.
            let Ok(reply) = (tokio::select! {
                biased;
                () = cut_fired(cut.as_ref()) => return Err(SessionError::Cut),
                opened = crate::router::timed_upstream(send.open(&member, exchange)) => opened,
            }) else {
                tracing::warn!(member = %member.upstream, attempt = attempts, unsent = ?members.unsent(), "the upstream send ended before its first reply");
                if let Some(url) = members.connect_required() {
                    if let Some(client) =
                        connect_refused(task, &url, resolver, books, effects).await?
                    {
                        return Ok(Attempted::Refused { client, attempts });
                    }
                }
                members.failed(&member, &unsent);
                continue 'attempts;
            };
            routed(effects, Some(&*member.upstream));
            // An upgrade session's usage is stated, and judged, inside the relay this reply may
            // commit to: its money follows the member before any of it is read.
            if message_session {
                members.answered_session(&member);
            }
            let mut fed = feed_on(
                task,
                reply,
                fed,
                cut.as_ref(),
                Some(resolver),
                books,
                effects,
            )
            .await?;
            // The plane opened more exchanges while it read this reply (UP_NEW: the call a look cleared):
            // each goes out once the one in hand has ended, and its reply is fed on its own id.
            while let Some(next) = fed.follow.pop_front() {
                if fed.broken
                    || fed.gone
                    || fed.blocked.is_some()
                    || fed.window.refused
                    || failing(fed.attempt.as_ref())
                {
                    break;
                }
                // A further datagram leg (UP_NEW on CARRIER_DATAGRAM) is dialled, never sent: the plane is handed
                // its outcome on its own exchange.
                if datagram_leg(&next) {
                    let answer = dial_leg(task, &next, cut.as_ref(), resolver, effects).await?;
                    answered(task, &mut fed, answer, Some(resolver), books, effects).await?;
                    continue;
                }
                // OUTPUT-GATE (a window per exchange): what the reply in hand left held is screened as its
                // own window and handed on before the further exchange opens, so the follow reply's content
                // never rides a window whose OUTPUT was stated for the reply before it.
                if fed.client.iter().any(super::port_session::content) {
                    let screening =
                        screen(task, &mut fed, Some(resolver), books, effects, true).await?;
                    if screening == Screen::Blocked {
                        break;
                    }
                    let releasing = effects.client().is_some() && !fed.client.is_empty();
                    if !hand_out(effects, &mut fed.client).await {
                        fed.gone = true;
                        break;
                    }
                    fed.window.released |= releasing;
                    fed.window.handed(&fed.client);
                    if screening == Screen::Ended {
                        break;
                    }
                }
                // The reply to a follow exchange is content of the same answer: the END that closed the
                // reply in hand closed its window, not the unit's screening, so it opens a new one.
                fed.window.ended = false;
                effects.dialled();
                resolver.reached();
                fed.on = next.id;
                // A further exchange's reply is awaited against the cut as the first one is;
                // what the replies before it fed stays the unit's, as for a client gone.
                let followed = tokio::select! {
                    biased;
                    () = cut_fired(cut.as_ref()) => None,
                    followed = send.follow(&member, next) => Some(followed),
                };
                let Some(followed) = followed else {
                    fed.gone = true;
                    break;
                };
                let Ok(reply) = followed else {
                    fed.broken = true;
                    break;
                };
                fed = feed_on(
                    task,
                    reply,
                    fed,
                    cut.as_ref(),
                    Some(resolver),
                    books,
                    effects,
                )
                .await?;
            }
            fed
        };
        if fed.broken {
            routed(effects, None);
            members.failed(&member, &unsent);
            continue;
        }
        if let Some(a) = fed
            .attempt
            .as_ref()
            .filter(|a| matches!(a.verdict, ATT_RETRY | ATT_HARD))
        {
            let failure = Failure {
                verdict: a.verdict,
                class: a.class,
                retry_after_s: a.retry_after_s,
            };
            // IF §12.12 C1-C4: a member that refused the attempt FC_AUTH and stated its challenge settles its own
            // binding first (a caller-mode STYLE_CHALLENGE member mints the caller's connect URL with it); the walk
            // then goes on by the verdict, and R_CONNECT_REQUIRED is answered only if it ends with no success.
            // A member that refused FC_AUTH without stating one (a plane below revision 4) is handed on as an empty
            // challenge: an uncredentialed first contact then connects as before any challenge existed.
            if failure.class == FC_AUTH {
                let challenge = fed.challenge.take();
                members
                    .challenged(&member, challenge.as_deref().unwrap_or_default())
                    .await;
            }
            // The plane's classification goes to the attempt's held reading now, by value: should it end
            // the walk, the attempt's settle still records the plane's verdict and reason.
            members.classified(&member, &failure, &a.reason);
            routed(effects, None);
            members.failed_stating(&member, &failure, &a.reason);
            // An attempt answer that continues the walk may raise needs: this member failed the request and
            // the walk goes on, so the need its answer stated is the one the later members must meet, whatever
            // the failure class. Core reads no class for it; the need is still an upstream reply's answer's
            // alone (port_session) and still names a declared want key (the loader). A served answer raises
            // nothing.
            if !fed.needs.is_empty() {
                let later = raised.get_or_insert_with(|| wants.clone());
                for need in std::mem::take(&mut fed.needs) {
                    later.raise(need);
                }
            }
            continue;
        }
        members.served(&member);
        // An answer served without its END to the client is screened whole all the same: refused before any
        // window went out, the refusal is the unit's answer; after, what is left to hand on is the plane's
        // error event in the caller's wire format.
        screen(task, &mut fed, Some(resolver), books, effects, true).await?;
        if let Some(refusal) = fed.blocked.take() {
            return Ok(Attempted::Blocked {
                refusal,
                member: member.upstream.clone(),
                attempts,
            });
        }
        return Ok(Attempted::Served {
            client: fed.client,
            member: member.upstream.clone(),
            attempts,
            attempt: fed.attempt,
            target: Box::new(member.clone()),
            wake_at: fed.wake_at,
        });
    }
}

/// What one probe found: the round's one finding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProbeOutcome {
    /// F_PROBE_OK = 1: the member answered correctly.
    Healthy,
    /// F_PROBE_OK = 0, or the far end never answered.
    Unhealthy,
    /// The plane does not probe this member (ATT_DECLINE): no verdict.
    Declined,
    /// The plane read the answer as a failing attempt (ATT_RETRY or ATT_HARD, its class and wait): the breaker
    /// reads it as it reads that verdict on the request path.
    Failed(Failure),
    /// The plane stated no reading of the answer: the carrier's own reading of it ([`UpSend::reading`]).
    Read(Outcome),
}

/// One health probe of `member` (FB_PROBES): `probe`, send what it asked, feed the reply, `end`. A probe whose
/// send fails is cancelled and unhealthy. The plane's reading of the answer is the finding: a failing ATTEMPT
/// verdict first, then F_PROBE_OK; where it states neither, the carrier's own reading of the answer (unhealthy
/// when the carrier keeps none). Every AUDIT row the probe's answers state is written on `books`, once.
pub async fn probe_member<K: Calls + ?Sized, S: UpSend>(
    calls: &K,
    member: &Candidate,
    wire_format: &str,
    wire_name: &str,
    send: &mut S,
    books: &dyn Books,
    effects: &dyn Effects,
) -> Result<ProbeOutcome, SessionError> {
    let (mut task, mut answer) = member.with_target(1, wire_format, wire_name, |t| {
        Task::probe(calls, t, effects)
    })?;
    // A probe applies no write: EMITs held behind one are settled now as not written.
    task.emits
        .after_writes(answer.emit_ticket(), false, effects);
    book(books, &answer);
    if answer
        .attempt
        .as_ref()
        .is_some_and(|a| a.verdict == ATT_DECLINE)
    {
        return Ok(ProbeOutcome::Declined);
    }
    let exchange = exchange_zero(answer.exchanges)?;
    let Ok(reply) = send.open(member, exchange).await else {
        return Ok(ProbeOutcome::Unhealthy);
    };
    let fed = feed(&mut task, reply, None, books, effects).await?;
    let mut last = task.end(effects)?;
    task.emits.after_writes(last.emit_ticket(), false, effects);
    book(books, &last);
    if let Some(a) = fed
        .attempt
        .as_ref()
        .or(last.attempt.as_ref())
        .filter(|a| matches!(a.verdict, ATT_RETRY | ATT_HARD))
    {
        return Ok(ProbeOutcome::Failed(Failure {
            verdict: a.verdict,
            class: a.class,
            retry_after_s: a.retry_after_s,
        }));
    }
    let well = last
        .facts
        .iter()
        .find(|(key, _)| *key == F_PROBE_OK)
        .map(|(_, value)| *value == FactVal::U(1));
    Ok(match well {
        Some(true) => ProbeOutcome::Healthy,
        Some(false) => ProbeOutcome::Unhealthy,
        None => send
            .reading()
            .map_or(ProbeOutcome::Unhealthy, ProbeOutcome::Read),
    })
}

/// One sighting of `member` (FB_PROBES with TGT_SIGHT already in its flags, IF §12.14): `probe` (the plane's listing
/// call), send what it asked, feed the reply, `end`; each SIGHT the `end` answer states for THIS member (its
/// configured upstream name) is recorded through `sightings`, the session resolver's own SIGHT path. A SIGHT naming
/// another party is ignored: a member is only ever sighted by its own listing. Nothing here is a health finding.
/// Answers whether a sighting was recorded. Every AUDIT row the answers state is written on `books`, once.
pub async fn sight_member<K: Calls + ?Sized, S: UpSend>(
    calls: &K,
    member: &Candidate,
    (wire_format, wire_name): (&str, &str),
    send: &mut S,
    books: &dyn Books,
    effects: &dyn Effects,
    sightings: &super::port_probes::Sightings,
) -> Result<bool, SessionError> {
    let (mut task, mut answer) = member.with_target(1, wire_format, wire_name, |t| {
        Task::probe(calls, t, effects)
    })?;
    task.emits
        .after_writes(answer.emit_ticket(), false, effects);
    book(books, &answer);
    if answer
        .attempt
        .as_ref()
        .is_some_and(|a| a.verdict == ATT_DECLINE)
    {
        return Ok(false);
    }
    let exchange = exchange_zero(answer.exchanges)?;
    let Ok(reply) = send.open(member, exchange).await else {
        return Ok(false);
    };
    feed(&mut task, reply, None, books, effects).await?;
    let mut last = task.end(effects)?;
    task.emits.after_writes(last.emit_ticket(), false, effects);
    book(books, &last);
    let mut recorded = false;
    for intent in &last.intents {
        let super::port_intents::Intent::Sight {
            party,
            catalog,
            items,
        } = intent
        else {
            continue;
        };
        let party = last.lent.text(*party);
        if party != &*member.upstream {
            tracing::warn!(
                party,
                member = %member.upstream,
                "a sighting named another party than the member sighted; not recorded"
            );
            continue;
        }
        let mut seen: smallvec::SmallVec<[(&str, [u8; 32]); 16]> = smallvec::SmallVec::new();
        seen.extend(super::port_intents::sighted_items(&last.lent, *items));
        match sightings.sight(party, *catalog, &seen).await {
            Ok(()) => recorded = true,
            Err(denied) => tracing::warn!(?denied, party, "a plane sighting was not recorded"),
        }
    }
    Ok(recorded)
}

/// How long to wait before probing again after a failed probe call: `RetrySite::PlaneProbe` (§12.3); `None` =
/// stop.
#[must_use]
pub fn probe_wait(policy: &dyn RetryPolicy, attempt: u32, error: &PortError) -> Option<Duration> {
    match policy.next(RetrySite::PlaneProbe, attempt, error) {
        Retry::After(wait) => Some(wait),
        Retry::Stop => None,
    }
}

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_upstream_tests.rs"]
pub(crate) mod tests;

#[cfg(test)]
#[cfg(busbar_unit_tests = "a")]
#[path = "tests/port_dial_tests.rs"]
mod dial_tests;
