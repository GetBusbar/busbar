// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use std::future::Future;

use busbar_contract::caps::{Pass, ReasonCode, RefusalCode, Route};
use busbar_contract::kept::Text;

use super::HeadFields;

/// A caller piece and opaque ownership that follows its allocation across a crossing.
/// A successful crossing retires the consumed allocation before any record/output waits or the
/// next read. A crossing that still borrows it after the session ends retains its custody.
#[derive(Default)]
pub struct SessionInput {
    /// The piece's allocation. Declared first so it is dropped before its custody owner.
    pub bytes: Vec<u8>,
    /// Optional allocation custody; the kernel neither inspects nor clones it.
    pub custody: Option<std::sync::Arc<dyn Send + Sync>>,
}

/// The operator's name of a member: the part of its lane key after the plane's separator.
pub(crate) fn operator_name(key: &[u8]) -> &[u8] {
    let sep = crate::governance::PLANE_LANE_SEP as u8;
    key.iter()
        .position(|b| *b == sep)
        .map_or(key, |at| &key[at + 1..])
}

/// One piece of the far end's reply.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FarPiece {
    /// The bytes.
    pub bytes: Vec<u8>,
    /// On the reply's first piece: the exact status number and its class. On a trailers piece
    /// (`fields`): the status the transport read off the trailers, where it read one.
    pub status: Option<(u32, u32)>,
    /// No piece follows.
    pub last: bool,
    /// On the reply's first piece: the far end's response head fields the plane's need keeps, in
    /// the far end's order, names lower-case (no other response field crosses).
    pub head: Vec<(Vec<u8>, Vec<u8>)>,
    /// The bytes are the far end's fields after its body (trailers): pushed with `PIECE_FIELDS`,
    /// and the plane decides what they mean.
    pub fields: bool,
    /// The walk's own status table (the breaker's `Disposition` of this piece's status) says this
    /// attempt fails over: the pump moves to the next member WITHOUT pushing the piece to the
    /// plane, while no byte has reached the caller.
    pub fail_over: bool,
    /// On the reply's first piece: the far end relays this answer as the unit's (a terminal's
    /// dispatch: a spill, the least-bad bypass, a queued slot), so it is never failed over: a
    /// retry verdict renders it, as 1.5.5 relayed a degraded dispatch's answer.
    pub relayed: bool,
    /// On the reply's last piece: the answer ended without completing (its connection failed, or
    /// the send's deadline passed, after its head). Pushed with `PIECE_CUT`.
    pub cut: bool,
    /// On a `cut` piece of a far end whose wire carries messages: the code it closed with, as its
    /// transport stated it (`PollConns::close_code`); `None` where it stated none.
    pub close_code: Option<u32>,
    /// On a body piece of a far end that answered a message transport handshake with 101: what the piece is of its
    /// message. `None` on every other piece (a byte stream has no messages).
    pub message: Option<FarMessage>,
}

/// One piece of a far end's message (see [`FarPiece::message`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FarMessage {
    /// The message's kind: `Some(true)` text, `Some(false)` binary; `None` where the connection table does
    /// not say (`PollConns::message_text`): the piece is then handed on as bytes.
    pub text: Option<bool>,
    /// The piece ends its message.
    pub fin: bool,
}

/// [`OutboundRequest::need`] of a request that rides the member's message transport (the plane stated
/// its message carrier): the far end resolves it to the member's need whose transport spells the base URL
/// `ws://` or `wss://` ([`super::far_end::MemberRoute::message_ride`]); a member with none is not sent to.
pub const RIDE_MESSAGES: u32 = u32::MAX;

/// A framed request/reply exchange uses the member's own need with the framed-messages carrier.
pub(super) const RIDE_FRAMED_MESSAGES: u32 = u32::MAX - 1;

/// What the walk answers for an attempt: the member to try, or the member set's exhaustion terminal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pick {
    /// The member the walk picked and admitted through its breaker, and the member set it picked it
    /// from (a member shapes its request per member set).
    Member {
        /// The member's configured name: the member set member's own shared name.
        name: Text,
        /// The member set's configured name: the member sets' own shared name for it.
        member_set: Text,
        /// Whether this attempt presents the caller's own credential (TGT_CALLER_OWNED), read from the
        /// member's one upstream credential source (a Caller or Connection source); the plane is told on
        /// every piece from this attempt on.
        caller_owned: bool,
        /// The provider the member is served by (the metering row's provider): the route's own
        /// shared name.
        provider: Text,
    },
    /// No member is left: the walk's exhaustion terminal, the status the caller is told and its
    /// Retry-After seconds (the floor the walk applies), when it names one.
    Exhausted {
        /// The status number.
        status: u32,
        /// The Retry-After seconds.
        retry_after: Option<u32>,
        /// The terminal's words (`busbar_kernel_egress::wire::Shed::detail`), the previous
        /// release's sentence for that shed.
        detail: &'static str,
    },
    /// The walk refuses for a hook's restriction: a fallback member set no member of which satisfies a
    /// required restrict the hooks decided (the previous release failed closed there rather than
    /// spill to an ineligible far end). The caller is answered as by the hook, with these words.
    Vetoed {
        /// The status number.
        status: u32,
        /// The words (the walk's own, fixed).
        text: &'static str,
    },
    /// The walk refuses the unit for `0` before any member was dialled: the member's credential,
    /// re-resolved for this attempt, is unavailable (`ReasonCode::CredentialUnavailable`). The
    /// plane renders the refusal in its own words.
    Refused(ReasonCode),
}

/// One attempt's request, as the plane bound it for the far end.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OutboundRequest {
    /// The member the walk picked: the pick's own shared name.
    pub member: Text,
    /// The member set the walk picked it from: the pick's own shared name.
    pub member_set: Text,
    /// The attempt's number, from `1`.
    pub attempt_no: u32,
    /// The verb.
    pub verb: Vec<u8>,
    /// The target.
    pub target: Vec<u8>,
    /// The wire format's head fields (the kernel adds the auth fields when it sends).
    pub fields: HeadFields,
    /// The body.
    pub body: Vec<u8>,
    /// The declared need's index plus one. `0` uses the member's own need. Core may also choose
    /// `RIDE_MESSAGES` or `RIDE_FRAMED_MESSAGES` from the exchange's carrier.
    pub need: u32,
    /// The plane marked the request's message text (`PIECE_OUT_TEXT` on a far-bound answer): a far
    /// end whose wire tells text from binary is written it as text.
    pub text: bool,
    /// The scope the exchange states for its credential call (`UpExchange::scope`); it is never a
    /// head field. A scope field the plane wrote in its own head is read first, as it always was.
    pub scope: Option<Vec<u8>>,
    /// The exchange waives its member's credential (`OUTBOUND_NONE`): no member credential is sent.
    /// The default, `false`, sends the member's credential.
    pub no_member_auth: bool,
    /// The exchange opened its body (UP_OPEN): the head states no body length, the body is sent without
    /// its end, and only an orderly close ends it ([`busbar_contract::conn::OpenDesc::open_body`]).
    pub open_body: bool,
    /// The exchange stated its target origin-relative (UP_ORIGIN_PATH, plane revision 2; the
    /// UP_ORIGIN_PATH ruling): the far end resolves `target` against the member's own origin (its url's scheme and
    /// authority), never under its url, and sends nothing for a target not of the one form. The default,
    /// `false`, joins `target` under the member's url.
    pub origin_path: bool,
}

/// THE ROUTE THE KERNEL RESOLVED FOR A UNIT, as its in-session hooks are scoped: the member set label its
/// walk runs under (empty for a direct route, as 1.5.5 labelled it) and the container its entry's
/// hooks are filed under (a member set route's label, or the direct route's entry).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RoutedScope {
    /// The member set label (routed-order planes: the global and this member set's hooks): the member set's shared
    /// name.
    pub member_set: busbar_contract::kept::Text,
    /// The container (gate-first planes: the hooks attached to this entry).
    pub container: busbar_contract::kept::Text,
}

/// THE FAR END: the kernel's egress walk and the connector stand behind it in production (member
/// pick, breaker, allow-list, pin, auth fields, the send); a test double in tests.
pub trait FarEnd: Sync {
    fn member<'a>(
        &'a self,
        token: &'a Pass<Route>,
        attempt_no: u32,
    ) -> impl Future<Output = Pick> + Send + 'a;

    fn send<'a>(
        &'a self,
        token: &'a Pass<Route>,
        request: OutboundRequest,
    ) -> impl Future<Output = bool> + Send + 'a;

    fn next<'a>(
        &'a self,
        token: &'a Pass<Route>,
    ) -> impl Future<Output = Option<FarPiece>> + Send + 'a;

    /// Start a fresh, admitted exchange on the member whose previous response completed.
    /// Implementations must recheck admission and credentials, never reuse a dispatch record.
    fn followup<'a>(
        &'a self,
        token: &'a Pass<Route>,
        request: OutboundRequest,
    ) -> impl Future<Output = bool> + Send + 'a {
        let _ = (token, request);
        async { false }
    }

    fn remaining(&self, token: &Pass<Route>) -> Option<usize> {
        let _ = token;
        None
    }

    fn failure(&self, token: &Pass<Route>) -> Option<&'static str> {
        let _ = token;
        None
    }

    fn scope(&self, token: &Pass<Route>) -> Option<RoutedScope> {
        let _ = token;
        None
    }

    /// The candidates of the member set the walk routes over, handed to `each` in member set order, each with
    /// its exact pricing lane (never its display wire name). `false` = this far end has none to
    /// show (no member set it routes over). `signals`: the opt-in signals a hook declared, the only
    /// ones read of each candidate.
    fn candidates(
        &self,
        token: &Pass<Route>,
        signals: crate::hooks::RequestedSignals,
        each: &mut dyn FnMut(super::hooks::CandidateFacts, &busbar_contract::kept::Text),
    ) -> bool {
        let _ = (token, signals, each);
        false
    }

    fn constrain(&self, token: &Pass<Route>, constraint: super::hooks::Constraint) {
        let _ = (token, constraint);
    }

    /// The needs (W_NEEDS) the walk's next picks are made under: from now on only a member whose
    /// capacity meets every one is taken, and the hooks are shown only those. A far end that walks no
    /// capacities (the default) takes none.
    fn need(&self, token: &Pass<Route>, needs: &super::port_upstream::Needs) {
        let _ = (token, needs);
    }

    fn attempt_span(&self, token: &Pass<Route>) -> tracing::Span {
        let _ = token;
        super::timing::attempt_span()
    }

    fn judged(&self, token: &Pass<Route>, fault: u8) {
        let _ = (token, fault);
    }

    /// The plane classified the attempt in hand as failed (`fault`, its wait and its `reason`) before the
    /// walk judges it ([`FarEnd::judged_waiting`]): a far end that holds a reading keeps the verdict with
    /// it, by value, so whoever records the reading records the plane's verdict and reason. Records
    /// nothing. A far end that holds no reading (the default) keeps nothing.
    fn classified(
        &self,
        token: &Pass<Route>,
        fault: u8,
        retry_after_s: Option<u64>,
        reason: Option<&str>,
    ) {
        let _ = (token, fault, retry_after_s, reason);
    }

    fn taken(&self, token: &Pass<Route>) {
        let _ = token;
    }

    fn judged_stating(&self, token: &Pass<Route>, fault: u8, reason: Option<&str>) {
        let _ = reason;
        self.judged(token, fault);
    }

    /// [`FarEnd::judged_stating`] for a plane verdict that states how long the member asked to be left alone
    /// (an ATTEMPT's `retry_after_s`, IF §12.3: FC_RATE_LIMIT/FC_OVERLOADED feed the walk's exhaustion wait). A far
    /// end that keeps no wait (the default) judges as `judged_stating` does, with the plane's `reason`.
    fn judged_waiting(
        &self,
        token: &Pass<Route>,
        fault: u8,
        retry_after_s: Option<u64>,
        reason: Option<&str>,
    ) {
        let _ = retry_after_s;
        self.judged_stating(token, fault, reason);
    }

    fn member_wait(&self, token: &Pass<Route>, member: &str) -> Option<u32> {
        let _ = (token, member);
        None
    }

    fn unsent(&self, token: &Pass<Route>) -> Option<RefusalCode> {
        let _ = token;
        None
    }

    /// Whether the walk's LAST attempted member failed on its own credential (its auth fields
    /// answered nothing, or its open or first read failed on the credential): an exhausted walk
    /// then ends `CredentialUnavailable`, never a retryable overload.
    fn credential_refused(&self, token: &Pass<Route>) -> bool {
        let _ = token;
        false
    }

    /// Whether core itself ended the attempt in hand, not its far end: its own time limit on a read or a write, or a
    /// message its signing or its transport refused to send.
    fn own_fault(&self, token: &Pass<Route>) -> bool {
        let _ = token;
        false
    }

    /// Whether the walk's outcome is NOT TRUSTED: at least one attempt was refused at its handshake
    /// because its far end is not the destination configured (its key moved from its pin, or its
    /// certificate does not name the host), and EVERY attempt was: none served and none failed for any
    /// other reason. An exhausted walk then ends not trusted (`R_NOT_TRUSTED`, 403), never "no upstream"
    /// (OWNER RULING 6). A mixed walk (one not trusted, another down) is the ordinary 503; each
    /// not-trusted member is audited and counted either way, and never charged to the breaker.
    fn untrusted(&self, token: &Pass<Route>) -> bool {
        let _ = token;
        false
    }

    /// Whether the walk's LAST attempt was refused for want of the caller's own connection to a
    /// caller-mode member's upstream (IF §12.12): the `RF_CONNECT_URL` core minted for the caller
    /// (empty = none could be). `None` = it was not.
    fn connect_required(&self, token: &Pass<Route>) -> Option<Box<str>> {
        let _ = token;
        None
    }

    /// Whether the walk's LAST attempt was a Caller-source member refused for the caller's own key (CALLER-KEY
    /// rule 7): the carrier's field name, which the exhausted 401 names. `None` = it was not.
    fn caller_carrier(&self, token: &Pass<Route>) -> Option<Box<str>> {
        let _ = token;
        None
    }

    /// With [`Self::caller_carrier`]: the key on that carrier was refused (by the member's outbound auth or the
    /// upstream), not absent; the exhausted 401 states that cause. `false` = it was not (the default).
    fn caller_key_refused(&self, token: &Pass<Route>) -> bool {
        let _ = token;
        false
    }

    /// IF §12.12 C1-C4: the attempt in hand failed FC_AUTH and its member stated `challenge`
    /// (F_MEMBER_REFUSAL). Only a STYLE_CALLER | STYLE_CHALLENGE member's binding acts on it (C6: any other
    /// ignores it): it settles that member alone (a connect URL minted with the challenge, kept as the walk's
    /// first; a forced refresh; or the cap reached), and the walk continues by its own verdict. Default: nothing.
    fn challenged<'a>(
        &'a self,
        token: &'a Pass<Route>,
        challenge: &'a str,
    ) -> impl Future<Output = ()> + Send + 'a {
        let _ = (token, challenge);
        async {}
    }

    /// C4: the `RF_CONNECT_URL` minted with the walk's FIRST member challenge (empty = none could be), read
    /// only once the walk ended with no success. `None` = no challenge was recorded.
    fn challenge_url(&self, token: &Pass<Route>) -> Option<Box<str>> {
        let _ = token;
        None
    }

    /// C3: a member challenge of the walk found the caller's challenged re-authorizations at their cap
    /// (`CHALLENGED_AUTHORIZATIONS_MAX`): the walk ends R_DENIED, never R_CONNECT_REQUIRED.
    fn challenge_denied(&self, token: &Pass<Route>) -> bool {
        let _ = token;
        false
    }

    /// C1 side effect: the attempt in hand was a caller-mode member's uncredentialed first contact (nothing
    /// presented). Read when the walk records it served: the unit is served anonymously.
    fn uncredentialed(&self, token: &Pass<Route>) -> bool {
        let _ = token;
        false
    }

    fn stated(&self, token: &Pass<Route>, labels: busbar_kernel_egress::ports::StatedLabels) {
        let _ = (token, labels);
    }

    fn deadline_ns(&self, now_ns: u64) -> u64 {
        let _ = now_ns;
        0
    }

    fn write<'a>(
        &'a self,
        token: &'a Pass<Route>,
        request: OutboundRequest,
    ) -> impl Future<Output = bool> + Send + 'a;

    /// The engine closes its side of a held message session (a framed far end that answered 101): the
    /// far end is written the close and no frame after it. `orderly` = the plane ended it (UP_END): only then
    /// is an open request body ended (E_END); any other close shuts it unended, and its stream is reset (a
    /// framed far end is written its close either way). `false` = nothing was written. A far end with no
    /// messages and no open body (the default) closes nothing.
    fn close<'a>(
        &'a self,
        token: &'a Pass<Route>,
        orderly: bool,
    ) -> impl Future<Output = bool> + Send + 'a {
        let _ = (token, orderly);
        async { false }
    }
}
