// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane port (IF §11.3). A `PlaneSession` is the kind's `SessionHandle` (§10.4): `Send`, `!Sync`, methods on
//! `&mut`, drop without `end` = `cancel`. W0-ABI stub: frozen signatures, `todo!()` bodies; L8 fills it.

use busbar_plugin_sdk::host_side::caller::BoxFut;
use busbar_plugin_sdk::records::Records;
use busbar_plugin_sdk::types::Pair;

use crate::{CallCx, FactRef, PortError};

pub type PlaneSession = crate::KindSession<busbar_plugin_sdk::host_side::boundary::kind::Plane>;

/// Core's own admission bits of a route (1.6.0): core-internal, never read from plugin bytes. The loader
/// derives them from the route's caller class ([`route_who_of`]); a plugin's RouteRec.auth is 0 (a nonzero
/// value is refused at load). The numbers are the retired plane AUTH_* numbers, so every consumer that
/// held a mask keeps its meaning.
pub mod route_who {
    /// A verified principal (an auth instance of the route's chain verified the credential).
    pub const PRINCIPAL: u32 = busbar_plugin_sdk::vocab::route1::WHO_PRINCIPAL;
    /// Verified when a credential is presented (a failing one is refused), else the anonymous principal.
    pub const OPTIONAL: u32 = busbar_plugin_sdk::vocab::route1::WHO_OPTIONAL;
    /// No credential is read; a presented one is ignored.
    pub const PUBLIC: u32 = busbar_plugin_sdk::vocab::route1::WHO_PUBLIC;
    /// A credential core issued for the route's resource.
    pub const TICKET: u32 = busbar_plugin_sdk::vocab::route1::WHO_TICKET;
    /// A signed sender, verified by the route's bound auth instances (`<term>.routes.<id>.auth_instances`)
    /// over the bounded body, unbilled.
    pub const SIGNED_INGRESS: u32 = busbar_plugin_sdk::vocab::route1::WHO_SIGNED_INGRESS;
    /// An operator principal (admin routes).
    pub const OPERATOR: u32 = busbar_plugin_sdk::vocab::route1::WHO_OPERATOR;
}

/// Core's own carrier numbers (1.6.0) where core names a far-end transport itself (far-end selection,
/// the held-request channel, framers). A plugin states CARRIER_DEFAULT (+ a T_PROTOCOL word) and the
/// loader refuses these numbers from it in UP_CARRIER, UP_NEW and CHANNEL.
pub mod core_carrier {
    /// Request/reply over HTTP; the held-request channel.
    pub const HTTP: u32 = 1;
    /// Framed messages over HTTP/2.
    pub const FRAMED_MESSAGES: u32 = 2;
    /// Duplex messages over an upgraded stream.
    pub const FRAMED_DUPLEX: u32 = 3;
}

/// The one place the bounds of a plane's W_* wants are held: the plugin loader proves an answer's accept grammar
/// against them, the kernel reads the proved wants and judges none of it again (INTERFACE-MOVE MC1).
pub mod wants {
    /// The longest sticky-routing key (W_STICKY; §8.6 round 13).
    pub const STICKY_KEY_MAX: usize = 256;

    /// The most W_NEEDS the walk an RV_ACCEPT states may carry.
    pub const ACCEPT_NEEDS_MAX: usize = 16;

    /// Whether `key` is a W_* want key (0x100..=0x1FF, §8.6: the wants a FORWARD, or an RV_ACCEPT, states).
    #[must_use]
    pub fn is_want(key: u32) -> bool {
        (0x100..0x200).contains(&key)
    }
}

/// The core admission bits ([`route_who`]) of one route, from its caller class (CALLER_*), its
/// RouteRec.flags and its D_ROUTE_ADMISSION words `(scope, money, callers)`: the one derivation (the
/// loader fills `RouteInfo.auth` with it; the kernel's `Who::of_route` reads the same rule).
/// HOLDER: PRINCIPAL, or OPERATOR on a ROUTE_ADMIN route. ANYONE: OPTIONAL. PUBLIC: PUBLIC. SIGNED: on a
/// data route that judges no scope, moves no money and keeps no per-caller state, SIGNED_INGRESS (the
/// signed-sender path); elsewhere PRINCIPAL (the billed principal its bound auth instances yield).
/// Issued-credential admission on a HOLDER route is a step of the HOLDER chain, not a bit here.
/// `None`: not a caller class.
pub const fn route_who_of(
    class: u32,
    flags: u32,
    admission: Option<(u32, u32, u32)>,
) -> Option<u32> {
    use busbar_plugin_sdk::plane::{
        CALLERS_SHARED, CALLER_ANYONE, CALLER_HOLDER, CALLER_PUBLIC, CALLER_SIGNED, MONEY_NONE,
        ROUTE_ADMIN, SCOPE_NONE,
    };
    Some(match class {
        CALLER_HOLDER if flags & ROUTE_ADMIN != 0 => route_who::OPERATOR,
        CALLER_HOLDER => route_who::PRINCIPAL,
        CALLER_ANYONE => route_who::OPTIONAL,
        CALLER_PUBLIC => route_who::PUBLIC,
        CALLER_SIGNED => {
            let judges_nothing = match admission {
                Some((scope, money, callers)) => {
                    scope == SCOPE_NONE && money == MONEY_NONE && callers == CALLERS_SHARED
                }
                None => false,
            };
            if flags == 0 && judges_nothing {
                route_who::SIGNED_INGRESS
            } else {
                route_who::PRINCIPAL
            }
        }
        _ => return None,
    })
}

/// Borrowed output, decoded from the call's OutBuf; valid until the sink returns.
pub enum PlaneOut<'o> {
    Respond {
        status: u16,
    },
    Header(&'o str, &'o [u8]),
    Body(&'o [u8]),
    Msg {
        flags: u32,
        bytes: &'o [u8],
    },
    End,
    /// Round 8: TRAILERS. The `Header` items that follow it, up to `End`, are client trailer fields; K8's serving
    /// task passes them to the client `TransportSession` as one `emit(E_TRAILERS, PAIR*)` before E_END (HTTP/2
    /// trailers-only when no body preceded it; HTTP/1.1 chunked trailers only when the client sent `TE: trailers`,
    /// else dropped and counted `plane_trailers_dropped_total`).
    Trailers,
    Forward {
        stream: bool,
    },
    Want(u32, FactRef<'o>),
    UpCarrier {
        carrier: u32,
        outbound: u32,
    },
    /// 1.6 growth, T_PROTOCOL: the protocol word of the exchange the UpCarrier or UpNew right before it opened
    /// (that exchange's carrier is CARRIER_DEFAULT). Core picks the client transport whose D_PROTOCOL is the word.
    UpProtocol(&'o str),
    /// Factual echo of the host-selected descriptor; never an execution admission.
    ResourceEcho(busbar_plugin_sdk::resource_admission::DescriptorEcho<'o>),
    UpMethod(&'o str),
    UpPath(&'o str),
    /// UP_ORIGIN_PATH (plane revision 2, the UP_ORIGIN_PATH ruling): the UpPath right before it is origin-relative,
    /// resolved against the member's own origin, never under its url. The loader hands it on only right after
    /// an UpPath of the one form (`busbar_plugin_sdk::plane::origin_path_ok`).
    UpOriginPath,
    UpScope(&'o str),
    UpBody(&'o [u8]),
    UpMsg {
        flags: u32,
        bytes: &'o [u8],
    },
    UpEnd,
    UpCut,
    /// UP_OPEN: exchange 0's request body is opened and stays open until UP_END (A1 design 4.3).
    UpOpen,
    /// Starts exchange n (≥ 1); the UpMethod/UpPath/UpScope/Header/UpBody/UpEnd that follow belong to it.
    UpNew {
        exchange: u32,
        carrier: u32,
        outbound: u32,
    },
    ExMsg {
        exchange: u32,
        flags: u32,
        stream: u64,
        bytes: &'o [u8],
    },
    Fact(u32, FactRef<'o>),
    Conversation(&'o [u8]),
    /// 1.6 growth, PROJECT_FIELD (`request` answer under RQ_PROJECT): one hook projection field, named by a key
    /// the plane declared (D_PROJECT_KEY), its text value.
    ProjectField(&'o str, &'o str),
    /// 1.6 growth, CONTENT (`request` answer under RQ_PROJECT): the plane's content document, of the type it
    /// declared (D_CONTENT_TYPE, `content_type`).
    Content {
        content_type: &'o str,
        bytes: &'o [u8],
    },
    /// OUTPUT-GATE, OUTPUT (request or piece answer of a unit whose request carried RQ_OUTPUT): the plane's
    /// output document, of the type it declared (D_OUTPUT_CONTENT_TYPE, `output_content_type`), stated once with
    /// client records or END of the answer, on every client-delivery path.
    Output {
        content_type: &'o str,
        bytes: &'o [u8],
    },
    /// OUTPUT-GATE, OUTPUT_UNREAD: the answer hands the client content its OUTPUT does not state (an image,
    /// audio, a block the plane does not describe). Core refuses the window it is in (fail closed).
    OutputUnread,
    /// Selected exchange-zero correlation; host authority is retained separately.
    SelectedResource(crate::codec::fallback_wire::SelectedResource<'o>),
    PreparedEstimates(crate::codec::fallback_wire::PreparedEstimates<'o>),
    AttemptUsage(crate::codec::fallback_wire::AttemptUsage<'o>),
    AttemptUsageEnd(crate::codec::fallback_wire::AttemptEnd),
    /// LEDGER (generic, SDK rc.2): the session's total so far of `thing`, in millionths of a unit.
    /// The LATEST row of a thing stands (never added to the earlier ones).
    Ledger {
        thing: &'o str,
        total_micros: u64,
    },
    /// LEDGER_UNREAD (generic, SDK rc.2): this answer's ledger could not be read, for `reason`
    /// (`ledger::LU_UNREADABLE` or `LU_TRUNCATED`).
    LedgerUnread {
        reason: u8,
    },
    /// ATTEMPT: the outcome of the current attempt (or DECLINE from `upstream`). reason is operator-only.
    Attempt {
        verdict: u32,
        class: u32,
        retry_after_s: u64,
        reason: &'o str,
    },
    /// AUDIT: one row for the kernel audit chain, under the request's verified principal.
    Audit {
        verdict: u32,
        action: &'o str,
        resource: &'o str,
    },
    /// RUN_USAGE (RUN-ONCE, 1.6.0): the USAGE rows of this answer are the final usage of the run whose work
    /// reference is `run.run` (the WK_REF text core answered its WORK_OPEN with), not the stating request's.
    /// At most one per answer (a second is BadRecords); USAGE rows without it bill the request as before.
    /// Rows of the plane's declared fee-unit classes are the answering request's fee report and stay on it; only
    /// the other rows are the run's usage.
    /// An answer to an RQ_RECOVERY request states no fee-unit row (BadRecords).
    RunUsage(RunUsage<'o>),
    Lookup {
        flags: u32,
        limit: u32,
        key: &'o [u8],
    },
    Store {
        flags: u32,
        ttl_s: u64,
        key: &'o [u8],
        value: &'o [u8],
    },
    Delete {
        flags: u32,
        key: &'o [u8],
    },
    Entitle {
        check: u32,
        grant: &'o str,
    },
    /// Round 16: JUDGE (§8.6). `dest` is the tail as UTF-8 (invalid UTF-8 is FAULT BadRecords, as every text
    /// tail). The adapter only decodes; K8's session task checks class ≤ 4 and flags ⊆ JUDGE_RESOLVE |
    /// JUDGE_REFUSE_PRIVATE (else FAULT BadRecords, quarantine + audit), then hands it to `PlaneJudge::judge` (§12.1).
    Judge {
        check: u32,
        class: u32,
        flags: u32,
        dest: &'o str,
    },
    Rendezvous {
        exchange: u32,
        flags: u32,
        description: &'o str,
    },
    /// 1.6 growth, I_ISSUE_FOR_RESOURCE (BA-E8): core issues, seals and stores a credential for the verified
    /// caller, good only for `resource` (IR_RESOURCE `<kind>:<value>`); `flags` = ISSUE_ONCE?, `ttl_s` is clamped
    /// by core, `record` = IR_RECORD (≤ MAX_ISSUED_RECORD). Answered by I_ISSUED in `piece(FROM_CORE, 0,
    /// P_ISSUED)`.
    IssueForResource {
        check: u32,
        flags: u32,
        ttl_s: u64,
        resource: &'o str,
        record: Option<&'o [u8]>,
    },
    /// A credential operation under the original caller's authority.
    Credential {
        check: u32,
        flags: u32,
        argument: &'o [u8],
    },
    /// MEMBER_SET_HEALTH: the live health of the named member set `set` (1..=128 bytes of UTF-8), one of this
    /// instance's own block, for the plane's admin views. Answered by MEMBER_SET_HEALTH_ANS in the `FROM_CORE`
    /// piece (P_SET) core writes for these intents.
    MemberSetHealth {
        check: u32,
        set: &'o str,
    },
    /// Raw nested records (H_METHOD, PUSH_URL, PAIR*, BODY); core's push queue copies and owns them.
    Push {
        ttl_s: u64,
        recs: Records<'o>,
    },
    /// PUSH_TARGET: set (flags 0: H_METHOD, PUSH_URL, PUSH_TRUST?, PUSH_REF, PAIR*) or delete (PT_DELETE:
    /// PUSH_REF) the held push target of a task, validated by the adapter; core answers in P_PUSH.
    PushTarget {
        check: u32,
        flags: u32,
        ttl_s: u64,
        recs: Records<'o>,
    },
    /// A held PUSH (its tail opens with PUSH_REF: the target's reference and task, then BODY), validated by the
    /// adapter; core answers in P_PUSH. Decided once, when the record is read: never an addressed push.
    PushHeld {
        ttl_s: u64,
        recs: Records<'o>,
    },
    WakeAt(u64),
    Detach {
        ttl_s: u64,
        flags: u32,
        key: &'o [u8],
    },
    Signal {
        flags: u32,
        key: &'o [u8],
    },
    /// HANDLE: the server-issued handle this session acts on (1..=128 bytes of text). The anonymous
    /// caller's caller reference; nothing for a verified caller.
    Handle(&'o str),
    Finish,
    /// The nested REC_PRED*/REC_PUT*/REC_DEL* records, validated by the adapter; core runs PluginRecords::commit.
    Commit {
        check: u32,
        ops: Records<'o>,
    },
    Sight {
        party: &'o str,
        catalog: Option<[u8; 32]>,
        items: Records<'o>, /* TR_ITEM pairs */
    },
    Trust {
        check: u32,
        op: u32,
        party: &'o str,
        item: Option<(&'o str, Option<[u8; 32]>)>,
    },
    /// Round 7: TRUST with op = TRUST_VERIFY (decoded separately; `Trust` never carries TRUST_VERIFY).
    TrustVerify {
        check: u32,
        party: &'o str,
        payload: &'o [u8],
        signatures: &'o [u8],
    },
    /// head = H_METHOD/H_PATH/PAIR* for a held-request channel (carrier = `core_carrier::HTTP`), empty otherwise.
    Channel {
        exchange: u32,
        carrier: u32,
        flags: u32,
        framing: u32,
        key: &'o str,
        head: Records<'o>,
    },
    ChReady {
        exchange: u32,
        tail: &'o [u8],
    },
    /// The `demux` answer. Round 18: `tail` = the DX_BROADCAST key or the DX_OUTSTANDING fallback, empty otherwise;
    /// the adapter FAULTs every combination §8.6 DemuxRec forbids.
    Demux {
        slot: u64,
        flags: u32,
        tail: &'o [u8],
    },
    /// Round 10: EMIT (§12.23). K8 hands it to `LineCarriers::emit` with the instance's Caller.
    Emit {
        carrier: u64,
        bytes: &'o [u8],
    },
    /// Round 10: WORK (§12.24). OPEN carries `target` (WK_TARGET) and `lifetime_s` (WK_LIFETIME, the run's
    /// lifetime, 1..=RUN_LIFETIME_MAX_S); FIND and SETTLE carry `reference` (WK_REF).
    Work {
        check: u32,
        op: u32,
        target: Option<&'o str>,
        reference: Option<&'o str>,
        lifetime_s: Option<u32>,
    },
}

/// Round 10: `carrier` (0 unless a ROUTE_LINE line) and `work` ("" unless RQ_RECOVERY), §8.6 PlaneReq.
pub struct PlaneIn<'a> {
    pub route: u32,
    pub flags: u32,
    pub auth: u32,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [Pair<'a>],
    pub identity: &'a [u8],
    pub request_id: u64,
    pub carrier: u64,
    pub work: &'a str,
    /** round 15 */
    pub ticket_record: &'a [u8],
}

pub struct TargetIn<'a> {
    pub attempt: u32,
    pub flags: u32,
    pub protocol: &'a str,
    pub member: &'a str,
    pub base_path: &'a str,
    pub upstream: &'a str,
    pub provider: &'a str,
    pub params: &'a [Pair<'a>],
    /// Opaque host-prepared records. Empty carries no resource authority.
    pub admission: &'a [u8],
}

/// One TRUST answer core encodes for P_TRUST (§12.14). `named` = TRUST_VERIFY's SIGNED_ALGORITHM/SIGNED_CRITICAL
/// text (round 7), "" otherwise; `items` is empty except for TRUST_STATE.
pub struct TrustAnswer<'a> {
    pub check: u32,
    pub verdict: u32,
    /// Current catalogue digest from the same coherent state read as verdict/items.
    pub catalog: Option<[u8; 32]>,
    pub items: &'a [TrustItem<'a>],
    pub named: &'a str,
}

pub struct TrustItem<'a> {
    pub name: &'a str,
    pub verdict: u32,
    pub approved: Option<[u8; 32]>,
    pub sighted: Option<[u8; 32]>,
}

/// Media sessions: one route's D_ROUTE_MEDIA, as the loader judged it (`accepts` 1..=1, `flags` MS_REMOTE?
/// | MS_MIRROR_ONLY?, MS_REMOTE only with MS_MIRROR_ONLY). Decoded once per image and fixed for the mounted
/// generation: a running session reads it and can never widen it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteMedia {
    /// The most RENDEZVOUS RV_ACCEPT one session on the route may state.
    pub accepts: u32,
    /// MS_* bits.
    pub flags: u32,
}

/// One declared route. `auth` = the core-internal admission bits ([`route_who`]) the loader derived from
/// the route's caller class ([`route_who_of`]); a plugin's RouteRec.auth is always 0.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouteInfo {
    pub route: u32,
    pub methods: u32,
    pub flags: u32,
    pub auth: u32,
    pub pattern: Box<str>,
    /// 1.6.0: always `None` (the plane route credential header is retired; a route's carriers come from
    /// its bound auth instances' D_CARRIER). Kept only until its last reader is gone.
    pub cred_header: Option<Box<str>>,
    /// Complete declared generic scope kinds; empty means this route does not opt in. A shared
    /// list: the mount table shares it with the route and copies no kind.
    pub resource_kinds: std::sync::Arc<[Box<str>]>,
}

/// One head-field rule of the entry-span choice (D_HEAD_SPAN), as the plane stated it: on an
/// arrival on one of `routes`, the first rule (in describe order) whose `field` the arrival carries,
/// its first value starting with `prefix` (`None`: any value), decides the entry span: `span`
/// (`None`: none), or the route's own D_ROUTE_SPAN where that route's `own` is set. Core reads no
/// word of any of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HeadSpan {
    /// The head field name, lowercase.
    pub field: Box<str>,
    pub prefix: Option<Box<str>>,
    pub span: Option<Box<str>>,
    /// (route, own): each declared route the rule is read on, once.
    pub routes: Box<[(u32, bool)]>,
}

/// One ledger thing a plane declared (generic D_LEDGER, SDK rc.2), as core keeps it: its name and the
/// operator's expectation of it per request (`<plane>.expected_units.<thing>`; `None` = no expectation, so a
/// budget on it is settle-only and a hook sees no expected units). The plane states no expectation.
#[derive(Clone, Debug, PartialEq)]
pub struct UsageClass {
    pub class: Box<str>,
    pub expected_units: Option<f64>,
}

/// SDK rc.2 (money ruling): `classes` (a plane's declared things) with the operator's expectation of each
/// (`<plane>.expected_units`, `expected`: thing -> count per request) filled in; a thing the operator names
/// none of keeps none. Refused (naming the thing): an expectation of a thing the plane does not ledger, or
/// one that is not a finite count at or above zero. The plane states no expectation: what a hook's cost
/// term (`CostTermRec.expected_units`) and a budget reserve read is the operator's alone.
///
/// # Errors
/// The refusal text, naming the key under `expected_units`.
pub fn with_expected(
    classes: &[UsageClass],
    expected: &std::collections::BTreeMap<String, f64>,
) -> Result<std::sync::Arc<[UsageClass]>, String> {
    if let Some(thing) = expected
        .keys()
        .find(|thing| !classes.iter().any(|class| *class.class == ***thing))
    {
        return Err(format!(
            "expected_units.{thing}: the plane ledgers no `{thing}` (its D_LEDGER things are the only names)"
        ));
    }
    if let Some((thing, value)) = expected
        .iter()
        .find(|(_, value)| !value.is_finite() || **value < 0.0)
    {
        return Err(format!(
            "expected_units.{thing}: {value} is not a count (a finite number at or above zero)"
        ));
    }
    Ok(classes
        .iter()
        .map(|class| UsageClass {
            class: class.class.clone(),
            expected_units: expected.get(&*class.class).copied(),
        })
        .collect())
}

/// Round 10: one answer core encodes for P_WORK (§8.8 `encode_work_answers`), in intent order. `reference` is
/// "" when refused; `target` is "" except for FIND.
pub struct WorkAnswer<'a> {
    pub check: u32,
    pub status: u32,
    pub state: u32,
    pub reference: &'a str,
    pub target: &'a str,
}

/// RUN_USAGE (RUN-ONCE), as `codec::plane::decode_run_usage` reads it: the run (its WK_REF text, the work core
/// opened for it) whose final usage the answer's USAGE rows are, and the plane's evidence digest, recorded beside
/// the run's receipt and never compared (the receipt digest is the run id, class and count only).
/// Rows of the plane's declared fee-unit classes are the answering request's fee report and stay on it; only the
/// other rows are the run's usage.
/// An answer to an RQ_RECOVERY request states no fee-unit row (BadRecords).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RunUsage<'o> {
    pub run: &'o str,
    pub evidence: [u8; 32],
}

/// One answer core encodes for the member-set health piece P_SET (`encode_set_answers`), in intent order.
/// `status` 0 = answered, else a generic REFUSED code (the encoder then writes every count as 0).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MemberSetAnswer {
    pub check: u32,
    pub status: u32,
    /// Any member of the set can take a call now.
    pub usable: bool,
    /// The calls now running on the set's members (sum).
    pub inflight: u64,
    /// The set's members' breaker trips (sum).
    pub trip_count: u64,
}

/// One D_PROTOCOL_CALLER_CARRIER item (BYOK rule 1): `protocol` (one of the plane's D_PROVIDER_PROTOCOL
/// words)'s callers may present their own upstream credential on `carrier` (the auth kind's carrier grammar,
/// a head field only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolCallerCarrier {
    pub protocol: Box<str>,
    pub carrier: crate::auth::DeclaredCarrier,
}

/// THE ONE rule of what a caller carrier may be (D_PROTOCOL_CALLER_CARRIER; designer 2A-sec-B TC3): a head field with no
/// proof flag; on `authorization` with the `Bearer` scheme stated, spelled as kinds/plane.rs D_PROTOCOL_CALLER_CARRIER
/// spells it (the move's row-15 text; core's carrier parser reads that field's bearer
/// token), on any other field with no scheme (it reads the whole value). The plugin loader refuses a describe
/// stating any other carrier, and assembly reads the same answer: the fact is judged once, never two ways.
#[must_use]
pub fn caller_carrier_readable(carrier: &crate::auth::DeclaredCarrier) -> bool {
    let bearer_field = carrier.field.eq_ignore_ascii_case("authorization");
    carrier.place == crate::auth::CarrierPlace::Header
        && !carrier.proof
        && match carrier.scheme.as_deref() {
            Some(scheme) => bearer_field && scheme == "Bearer",
            None => !bearer_field,
        }
}

pub trait PlanePort: Send + Sync + 'static {
    fn routes(&self) -> &[RouteInfo];
    /// The admission `route` states (plane 1.0's D_ROUTE_ADMISSION), if it states one: the scope, money
    /// and callers words and the walk kind, as the image wrote them. The kernel builds the route's record
    /// from these. `None` is "not stated", never a default: the mount table refuses such a route
    /// (`RouteRefused::NoAdmission`), as the loader refuses an image whose route states none.
    fn route_admission(&self, route: u32) -> Option<(u32, u32, u32, &str)> {
        let _ = route;
        None
    }
    /// The caller class `route` states (D_ROUTE_CALLER: CALLER_HOLDER / CALLER_ANYONE / CALLER_SIGNED), if it
    /// states one. Core serves a CALLER_SIGNED route only once config binds it to its auth instances.
    fn route_caller(&self, route: u32) -> Option<u32> {
        let _ = route;
        None
    }
    /// The money units `route` may charge (D_ROUTE_CHARGES), if it states them: a subset of the
    /// plane's declared usage classes, empty for a counted unit (grant, limits and audit, no money).
    /// `None` is "not stated": the route charges every declared class (fails closed), so no route
    /// written before the item moves less money than it did.
    fn route_charges(&self, route: u32) -> Option<&[Box<str>]> {
        let _ = route;
        None
    }
    /// The media sessions `route` opens (D_ROUTE_MEDIA), if it declares any. `None`: the route states no
    /// RENDEZVOUS on any unit (default closed).
    fn route_media(&self, route: u32) -> Option<RouteMedia> {
        let _ = route;
        None
    }
    /// D_ROUTE_EMPTY_WALK: this Walk route serves even without a configured member. This affects
    /// mounting alone; the route's caller verification and admission still apply in full.
    fn route_serves_empty_walk(&self, route: u32) -> bool {
        let _ = route;
        false
    }
    /// D_ROUTE_ISSUES: the units of `route` issue a credential (I_ISSUE_FOR_RESOURCE). Core judges such a unit's
    /// caller (issues as itself) and reserves one ticket-quota place before money and before any dial, and
    /// refuses an issue on a route that does not state it (`undeclared_route`). `false` (the default, and a port
    /// that predates the item): the route's units issue nothing.
    fn route_issues(&self, route: u32) -> bool {
        let _ = route;
        false
    }
    /// 1.6.0: always `None` (the plane route challenge is retired; the 401 challenge comes from the
    /// bound auth instance's D_CHALLENGE). Kept only until its last reader is gone.
    fn route_challenge(&self, route: u32) -> Option<&str> {
        let _ = route;
        None
    }
    /// The entry-span name `route` states (D_ROUTE_SPAN), if it states one: core builds one
    /// callsite for it when it binds the route and reads no word of it. Additive: a port that
    /// predates the item states none, and its routes open core's `forward` span alone.
    fn route_span(&self, route: u32) -> Option<&str> {
        let _ = route;
        None
    }
    /// The head-field rules of the entry-span choice (D_HEAD_SPAN), in describe order: core reads
    /// them before a route's D_ROUTE_SPAN. Additive: a port that predates the item states none,
    /// and its routes open their D_ROUTE_SPAN alone.
    fn head_spans(&self) -> &[HeadSpan] {
        &[]
    }
    /// The fact keys the plane declares (D_FACT_KEY), in describe order: (key, FK_* flags, name).
    /// Core copies an FK_LABEL fact, opaque, under its declared name. Additive: a port that
    /// predates the item declares none.
    fn fact_keys(&self) -> &[(u32, u32, Box<str>)] {
        &[]
    }
    /// Declared kinds for this route; empty means no native resource-admission producer.
    fn resource_kinds(&self, route: u32) -> &[Box<str>] {
        self.routes()
            .iter()
            .find(|r| r.route == route)
            .map_or(&[], |r| &r.resource_kinds[..])
    }
    /// Pure inventory/selection records, validated before return. Unsupported by default;
    /// callers must never use a failure to fall back to weaker authorization.
    fn resource_facts(
        &self,
        _mode: u32,
        _req: &PlaneIn<'_>,
        _body: &[u8],
        _byte_limit: usize,
    ) -> Result<Vec<u8>, PortError> {
        Err(PortError::Refused {
            code: busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
            text: "resource admission is unavailable".into(),
            error: None,
        })
    }

    fn protocols(&self) -> &[Box<str>];
    /// The opened image's JSON schema for its keys in a provider entry (D_PROVIDER_SCHEMA).
    fn provider_schema(&self) -> Option<&str> {
        None
    }
    fn usage_classes(&self) -> &[UsageClass];
    /// Frozen D_ATTEMPT_CLASS subset. An opted-in image cannot use the legacy empty default.
    fn attempt_classes(&self) -> &[Box<str>] {
        &[]
    }
    /// The same two lists ([`Self::usage_classes`], [`Self::attempt_classes`]) as the image's
    /// own shared storage: a session freezes its declaration by sharing them, so it copies no
    /// class per request. No default: a port that copied here would do it on every request.
    fn usage_shared(&self) -> (std::sync::Arc<[UsageClass]>, std::sync::Arc<[Box<str>]>);
    fn facts(&self) -> u64;
    /// D_TICK_S, if declared.
    fn tick_s(&self) -> Option<u64>;
    /// D_SESSION_CEILING_S: the session ceiling the plane states in whole seconds (its protocol's
    /// specification, or its own documented default). `None`: it states none, and core puts no
    /// number of its own in its place. Additive: a port that predates the item states none.
    fn session_ceiling_s(&self) -> Option<u64> {
        None
    }
    /// D_RETAIN_MAX: how many records stored with LK_RETAIN core keeps for one instance of this
    /// plane, across every caller scope, the oldest-written out first (the number the plane's own
    /// documentation states). `None`: it states none, and an LK_RETAIN STORE fails. Additive: a
    /// port that predates the item states none.
    fn retain_max(&self) -> Option<u64> {
        None
    }
    /// D_CHECKED_KIND: the scope kinds the plane checks a caller's grant under that no route's
    /// admission states. Core declares them with the route-stated kinds when the plane mounts.
    /// Additive: a port that predates the item states none.
    fn checked_kinds(&self) -> &[Box<str>] {
        &[]
    }
    /// D_MOUNT: the path below core's `public_url` at which the plane instance is one protected
    /// resource. Core binds the instance's routes to `<public_url><mount>` unless the operator wrote
    /// its audience, and mounts no route that reads a caller's credential where it cannot name that
    /// resource. Additive: a port that predates the item states none.
    fn mount(&self) -> Option<&str> {
        None
    }
    /// D_HEAD_READ: the client head field names the plane reads, lowercase exact names or a name ending in
    /// one `*` (a prefix). Core lends the plane a client head field only if one matches AND the field is not a
    /// declared credential carrier. Empty (the default, and a port that predates the item): the plane is lent
    /// no client head field.
    fn head_read(&self) -> &[Box<str>] {
        &[]
    }
    /// D_REWRITE_KEY (SECURITY, PT2b F13G): the top-level keys a hook's REWRITE may carry for this plane, at most
    /// 16. Core hands the plane a REWRITE only when it is one JSON object whose every top-level key is one of
    /// these. Empty (the default, and a port that predates the item): the plane is handed no REWRITE.
    fn rewrite_keys(&self) -> &[Box<str>] {
        &[]
    }
    /// D_PROTOCOL_CALLER_CARRIER (BYOK rule 1): per protocol word, the head fields a caller may present its
    /// own upstream credential on, in preference order. Empty (the default, and a port that predates the item):
    /// no protocol of the plane can be a Caller source.
    fn caller_carriers(&self) -> &[ProtocolCallerCarrier] {
        &[]
    }
    /// D_REFUSAL_ENVELOPE: whether the plane renders every refusal on `route` in its protocol, those
    /// core decides before any caller is verified included. Additive: a port that predates the item
    /// renders none of them, and core writes its own envelope there.
    fn refusal_envelope(&self, _route: u32) -> bool {
        false
    }
    /// D_OUTPUT_CONTENT_TYPE (OUTPUT-GATE): the name of the output document the plane states as OUTPUT
    /// under RQ_OUTPUT. `None`: it cannot state its output, and core refuses at load an output gate
    /// attached where it serves. Additive: a port that predates the item states none.
    fn output_content_type(&self) -> Option<&str> {
        None
    }
    /// D_ENDING: the plane answers core's end-with-reason (`P_ENDING`) and low-balance notice
    /// (`P_LOW_BALANCE`) on its live sessions. Additive: a port that predates the item states it not,
    /// and core ends its held units with no last message from it.
    fn ending(&self) -> bool {
        false
    }
    /// D_HELD_PUSH: the plane's sessions state PUSH_TARGET and the held PUSH. Core assembles held push for the
    /// instance (its target table and the cold-path refresh) only then. `false` (the default, and a port that
    /// predates the item): the instance has no held push at all.
    fn held_push(&self) -> bool {
        false
    }
    /// D_ADMIN_OPENAPI: the OpenAPI fragment of the plane's ROUTE_ADMIN routes (round 8), for the admin document.
    fn admin_openapi(&self) -> Option<&str>;
    /// Charges this plane's image for a once rule core found one of its answers to break (IF §8.6: handled
    /// exactly as an adapter FAULT): the instance is quarantined and `plugin_fault` audited.
    fn charge(&self, reason: busbar_plugin_sdk::fail::FaultReason);
    /// Ok(session) even when the plane answered locally; core then calls `end`. A REFUSED/FAILED answer (no
    /// token, §10.4) is Err(PortError::Refused/Failed) and no session exists; core renders the refusal.
    fn request(
        &self,
        req: &PlaneIn<'_>,
        body: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<PlaneSession, PortError>;
    fn upstream(
        &self,
        s: &mut PlaneSession,
        t: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError>;
    /// Pure preparation after the caller establishes live selected-command admission and runs hooks.
    /// A successful answer contains exactly one channel and non-effectful facts; it is not authority.
    fn channel(
        &self,
        _s: &mut PlaneSession,
        _target: &TargetIn<'_>,
        _sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(PortError::Refused {
            code: busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
            text: "selected channel preparation is unavailable".into(),
            error: None,
        })
    }
    /// Round 18: the adapter accepts Forward/Want/Expect in a FROM_CORE answer only and FAULTs them beside an intent
    /// other than ONE WORK_OPEN (ruling XD-REC259 (a), c1) or in a FROM_CLIENT/FROM_UPSTREAM answer; K8's session task, which alone knows whether this session already
    /// forwarded or began its response, applies the once rule (a second or late Forward is handled exactly as an
    /// adapter FAULT: the session ends, the image is charged, §8.6 deferred FORWARD).
    fn piece(
        &self,
        s: &mut PlaneSession,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError>;
    /// Calls piece once using charged caller-owned output, returning its fully validated record length.
    /// The caller must establish admission and live lease authority before entry, classify the complete
    /// answer, and acquire any required general capacity before applying effects. No sink runs here.
    /// Foreign/test ports must opt into this contract; the default never falls back to pooled `piece`.
    fn piece_fixed(
        &self,
        s: &mut PlaneSession,
        from: u32,
        exchange: u32,
        flags: u32,
        bytes: &[u8],
        out: &mut [u8],
    ) -> Result<usize, PortError> {
        let _ = (s, from, exchange, flags, bytes, out);
        Err(PortError::Refused {
            code: busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
            text: "".into(),
            error: None,
        })
    }

    /// Decode a fixed piece answer with this instance's declaration. No plugin is invoked. The caller
    /// retains the bytes returned by piece_fixed and admits the complete general answer before effects.
    fn decode_fixed_piece(
        &self,
        _from: u32,
        _exchange: u32,
        _bytes: &[u8],
        _sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError> {
        Err(PortError::Refused {
            code: busbar_plugin_sdk::fail::refused::R_UNSUPPORTED,
            text: "fixed piece decoding is unavailable".into(),
            error: None,
        })
    }
    fn rewrite(
        &self,
        s: &mut PlaneSession,
        conversation: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError>;
    /// Consumes the session (no cancel afterwards).
    fn end(&self, s: PlaneSession, sink: &mut dyn FnMut(PlaneOut<'_>)) -> Result<(), PortError>;
    /// what = RENDER_REFUSAL (arg = plane::encode_refusal) or RENDER_CATALOG (arg = plane::encode_catalog), §8.8.
    /// Round 9: the sink sees Respond, Header*, Body?, then optionally Trailers + Header*, then End; any other
    /// item is FAULT BadRecords. K8 hands Trailers exactly as in a session (`emit(E_TRAILERS)`, trailers-only on
    /// HTTP/2 when no Body preceded it).
    fn render(
        &self,
        req: &PlaneIn<'_>,
        what: u32,
        arg: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError>;
    fn probe(
        &self,
        t: &TargetIn<'_>,
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<PlaneSession, PortError>;
    /// Sessionless: the attachment slot of one framed inbound channel message (§12.19).
    fn demux(
        &self,
        key: &str,
        message: &[u8],
        sink: &mut dyn FnMut(PlaneOut<'_>),
    ) -> Result<(), PortError>;
    fn admin<'a>(
        &'a self,
        cx: CallCx,
        op: u32,
        arg: &'a [u8],
    ) -> BoxFut<'a, Result<Vec<u8>, PortError>>;
}
