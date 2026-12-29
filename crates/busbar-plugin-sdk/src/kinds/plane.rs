// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Plane plugin kind (`Plane` trait, `plane` module, wire records, and host proxy).

#[cfg(feature = "host")]
macro_rules! plane_opener_pair {
    ($name:ident, $deferred:ident, $bit:expr, ($($arg:ident: $ty:ty),*), |$self:ident, $lease:ident| $body:expr) => {
        pub fn $name<'o>(&$self, buf: &'o mut crate::host_side::out_bufs::HostOut, $($arg: $ty),*) -> Result<(Option<SessionHandle>, crate::host_side::answer::Answer<'o>), crate::fail::CallError> {
            let (s, a) = crate::host_side::proxy::opener::<Marker>(&$self.inst, crate::host_side::proxy::entry($bit), buf, |$lease| $body)?;
            Ok((s.map(|session| SessionHandle { inst: std::sync::Arc::clone(&$self.inst), session }), a))
        }
        pub fn $deferred<'o>(&$self, buf: &'o mut crate::host_side::out_bufs::HostOut, $($arg: $ty),*) -> Result<(Option<SessionHandle>, crate::host_side::answer::DeferredAnswer<'o>), crate::fail::CallError> {
            let (s, a) = crate::host_side::proxy::opener_deferred::<Marker>(&$self.inst, crate::host_side::proxy::entry($bit), buf, |$lease| $body)?;
            Ok((s.map(|session| SessionHandle { inst: std::sync::Arc::clone(&$self.inst), session }), a))
        }
    };
}

#[cfg(feature = "host")]
macro_rules! plane_sync_pair {
    ($name:ident, $deferred:ident, $bit:expr, ($($arg:ident: $ty:ty),*), |$self:ident, $lease:ident| $body:expr) => {
        pub fn $name<'o>(&$self, buf: &'o mut crate::host_side::out_bufs::HostOut, $($arg: $ty),*) -> Result<crate::host_side::answer::Answer<'o>, crate::fail::CallError> {
            crate::host_side::proxy::sync(&$self.inst, crate::host_side::proxy::entry($bit), buf, |$lease| $body)
        }
        pub fn $deferred<'o>(&$self, buf: &'o mut crate::host_side::out_bufs::HostOut, $($arg: $ty),*) -> Result<crate::host_side::answer::DeferredAnswer<'o>, crate::fail::CallError> {
            crate::host_side::proxy::sync_deferred(&$self.inst, crate::host_side::proxy::entry($bit), buf, |$lease| $body)
        }
    };
}

#[cfg(feature = "host")]
macro_rules! plane_session_pair {
    ($name:ident, $deferred:ident, $bit:expr, ($($arg:ident: $ty:ty),*), |$self:ident, $lease:ident| $body:expr) => {
        pub fn $name<'o>(&mut $self, buf: &'o mut crate::host_side::out_bufs::HostOut, $($arg: $ty),*) -> Result<crate::host_side::answer::Answer<'o>, crate::fail::CallError> {
            crate::host_side::proxy::sync(&$self.inst, crate::host_side::proxy::entry($bit), buf, |$lease| $body)
        }
        pub fn $deferred<'o>(&mut $self, buf: &'o mut crate::host_side::out_bufs::HostOut, $($arg: $ty),*) -> Result<crate::host_side::answer::DeferredAnswer<'o>, crate::fail::CallError> {
            crate::host_side::proxy::sync_deferred(&$self.inst, crate::host_side::proxy::entry($bit), buf, |$lease| $body)
        }
    };
}

crate::kind! {
    /// Protocol plane mapping client requests to upstream exchanges, reporting facts, usage, and intents.
    /// Per-request state lives in `Session`; cross-request state lives in core records (`LOOKUP`/`STORE`/`DELETE`).
    pub trait Plane: kind = 6, abi = 1, session {
        views {
        /// Inbound client request (or recovery request when `flags` has `RQ_RECOVERY`).
        /// Pre-authentication `select_resources` calls zero `auth`/`carrier` and leave `identity`/`ticket_record`/`work` empty.
        pub struct PlaneReq<'a> {
            pub route: u32,
            pub flags: u32,
            pub auth: u32,
            pub _r: u32,
            pub method: crate::types::Str<'a>,
            pub path: crate::types::Str<'a>,
            pub query: crate::types::Str<'a>,
            pub headers: crate::types::Slice<'a, crate::types::Pair<'a>>,
            pub identity: crate::types::Bytes<'a>,
            pub request_id: u64,
            pub carrier: u64,
            pub work: crate::types::Str<'a>,
            pub ticket_record: crate::types::Bytes<'a>,
        }
        /// Chosen upstream attempt or probe target. URL, TLS pin, and client identity stay in core.
        /// `provider` is the canonical JSON projection of this plane's `D_PROVIDER_SCHEMA` keys (or `{}`).
        pub struct Target<'a> {
            pub attempt: u32,
            pub flags: u32,
            pub protocol: crate::types::Str<'a>,
            pub member: crate::types::Str<'a>,
            pub base_path: crate::types::Str<'a>,
            pub upstream: crate::types::Str<'a>,
            pub provider: crate::types::Str<'a>,
            // `path` param is the raw UTF-8 static path+query override; `base_path` stays separate.
            pub params: crate::types::Slice<'a, crate::types::Pair<'a>>,
            // Host-prepared admission records; empty grants no resource authority.
            pub admission: crate::types::Bytes<'a>,
        }
        }
        pods {
        /// Credential intent (`flags` = `need::credential::MINT` or `REVOKE`; tail = arg0).
        pub struct CredentialRec {
            pub check: u32,
            pub flags: u32,
        }
        /// Core answer to `CREDENTIAL` (on mint success, followed by nested `PAIR` of id and signed token).
        pub struct CredentialAns {
            pub check: u32,
            pub status: u32,
            pub exp: u64,
        }
        pub struct ResourceEchoRec {
            pub invocation: u64,
            pub generation: u64,
            pub route: u32,
            pub descriptor: u32,
        }
        pub struct Respond {
            pub status: u32,
            pub flags: u32,
        }
        pub struct Forward {
            pub flags: u32,
            pub _r: u32,
        }
        /// Route-scoped describe header (`_r` = 0).
        pub struct RouteHeaderRec {
            pub route: u32,
            pub _r: u32,
        }
        /// Optional carrier and outbound credential mode for upstream exchange 0 (`CARRIER_*`, `OUTBOUND_*`).
        pub struct UpCarrier {
            pub carrier: u32,
            pub outbound: u32,
        }
        /// Opens additional upstream exchange `exchange` (>= 1) on the session's current target.
        /// Under `CARRIER_DATAGRAM`, `PAIR*` specifies either `mirror=<client_exchange>` or `media`/`channel` lines.
        pub struct UpNew {
            pub exchange: u32,
            pub carrier: u32,
            pub outbound: u32,
            pub _r: u32,
        }
        /// Duplex message or fragment header (`flags` = `MSG_*`; tail = payload).
        pub struct MsgRec {
            pub flags: u32,
            pub _r: u32,
        }
        /// Exchange message on `exchange` and `stream` (tail = payload; always empty with `MSG_FLUSH`).
        pub struct ExMsg {
            pub exchange: u32,
            pub flags: u32,
            pub stream: u64,
        }
        /// Core-written stream kind header (`SK_MEDIA` or `SK_CHANNEL`) delivered once per rendezvous stream before payloads.
        pub struct StreamKindRec {
            pub kind: u32,
            pub line: u32,
        }
        /// Record lookup (`LK_PREFIX`, `LK_CALLER`, `LK_CHAIN`; tail = key, plus 8-byte LE `after` seq for `LK_CHAIN`).
        pub struct LookupRec {
            pub flags: u32,
            pub limit: u32,
        }
        /// Core-written chain verification summary after `LK_CHAIN` hits (`broken_at == 0` when all entries verify).
        pub struct ChainState {
            pub lookup: u32,
            pub _r: u32,
            pub len: u64,
            pub broken_at: u64,
        }
        /// Core-written lookup hit (`lookup` = 0-based intent index; tail = key then value).
        pub struct LookupHit {
            pub lookup: u32,
            pub key_len: u32,
        }
        /// Single-key store intent (`flags` = `LK_CALLER` | `LK_CHAIN` | `LK_RETAIN`; `ttl_s` 0 = no expiry; tail = key + value).
        /// `LK_CHAIN` appends a verified entry (`<= 64 KiB`, `ttl_s` must be 0, disallowed in `COMMIT`).
        pub struct StoreRec {
            pub flags: u32,
            pub key_len: u32,
            pub ttl_s: u64,
        }
        /// Durable push delivery intent (tail = nested `H_METHOD`, `PUSH_URL`, `PUSH_TRUST?`, `PUSH_REF?`, `PAIR*`, `BODY`).
        pub struct PushRec {
            pub ttl_s: u64,
        }
        /// Held push target set (`flags = 0`, requires verified caller and non-zero `ttl_s`) or delete (`PT_DELETE`).
        /// Core validates HTTPS/no-userinfo and seals headers+query so the plane never retrieves target credentials.
        pub struct PushTargetRec {
            pub check: u32,
            pub flags: u32,
            pub ttl_s: u64,
        }
        /// Core-written answer in `P_PUSH` (`status == 0` on success; SET includes a 32-hex-char target reference).
        pub struct PushAns {
            pub check: u32,
            pub status: u32,
        }
        pub struct WakeAt {
            pub mono_ns: u64,
        }
        /// Core refusal decision (`status` clamped 400..=599, generic `R_*`/`F_*` code `< 0x100`, tail <= 300 bytes UTF-8).
        pub struct RefusalRec {
            pub status: u32,
            pub code: u32,
        }
        /// Upstream attempt classification (`verdict` = `ATT_*`, `class` = `FC_*`, tail = operator-only scrubbed reason).
        pub struct AttemptRec {
            pub verdict: u32,
            pub class: u32,
            pub retry_after_s: u64,
        }
        /// Compliance audit row under the request's verified principal (`verdict` = `AUDIT_*`; tail = action + resource).
        pub struct AuditRec {
            pub verdict: u32,
            pub action_len: u32,
        }
        /// Caller grant check intent (`check` echoed in `ENTITLE_ANS`; tail = grant name).
        pub struct EntitleRec {
            pub check: u32,
            pub _r: u32,
        }
        /// Core-written grant answer (`granted` = 1 or 0).
        pub struct EntitleAns {
            pub check: u32,
            pub granted: u32,
        }
        /// Media session description (`RV_ACCEPT` client offer or `RV_REMOTE` upstream answer; tail = description text).
        /// Pre-forward `RV_ACCEPT` may be followed once by up to 21 walk wants (`W_MEMBER`, `W_UPSTREAM`, `W_STICKY`, `W_STREAM`, `W_SIGHT`, <=16 `W_NEEDS`); deferred `FORWARD` must match.
        pub struct RendezvousRec {
            pub exchange: u32,
            pub flags: u32,
        }
        /// Keep session alive past client response until `FINISH` or clamped `ttl_s`; tail registers an in-process signal key.
        pub struct DetachRec {
            pub ttl_s: u64,
            pub flags: u32,
            pub _r: u32,
        }
        /// Best-effort in-process signal to detached sessions of this instance registered under tail key (`LK_CALLER` scopes to subject).
        pub struct SignalRec {
            pub flags: u32,
            pub _r: u32,
        }
        /// Atomic record commit intent (tail = nested `REC_PRED*`, `REC_PUT*`, `REC_DEL*`; answered by `COMMITTED`).
        pub struct CommitRec {
            pub check: u32,
            pub _r: u32,
        }
        /// Core-written commit result (`outcome` = `APPLIED` | `CONFLICT` with `failed` index | 0 with `status` = refusal code).
        pub struct CommittedRec {
            pub check: u32,
            pub outcome: u32,
            pub failed: u32,
            pub status: u32,
        }
        /// Counterparty sighting report (tail = nested `TR_PARTY`, `TR_CATALOG?`, `TR_ITEM*`; under `SIGHT_RAW_JSON` one `TR_MANIFEST_DOC?` before the items, and `TR_MANIFEST_ITEM*` among them); drift quarantines automatically.
        pub struct SightRec {
            pub flags: u32,
            pub _r: u32,
        }
        /// Trust book query (`TRUST_SERVES`, `TRUST_STATE`, or `TRUST_VERIFY` against core-held counterparty roots; answered by `TRUST_ANS`).
        pub struct TrustRec {
            pub check: u32,
            pub op: u32,
        }
        /// Core-written trust verdict (`DISTRUST_*` or `SIGNED_*`; tail carries `TR_ITEM_STATE*` or offending algorithm/critical member).
        pub struct TrustAns {
            pub check: u32,
            pub verdict: u32,
        }
        /// Item entry in `TRUST_STATE` (`flags` = `TS_APPROVED` | `TS_SIGHTED`; tail = name, optional 32B approved/sighted digests).
        pub struct TrustItemState {
            pub verdict: u32,
            pub flags: u32,
            pub name_len: u32,
            pub _r: u32,
        }
        /// Attach `exchange` to a core-owned long-lived channel (`CARRIER_STDIO` or `CARRIER_DEFAULT`, `CH_FRAME_*`, `CH_PER_CALLER` | `CH_SERIAL`).
        pub struct ChanRec {
            pub exchange: u32,
            pub carrier: u32,
            pub flags: u32,
            pub framing: u32,
        }
        /// Core-written `P_CHANNEL` attachment (`greet == 1` must initialize and answer `CH_READY` before other attachments send).
        pub struct ChanAttach {
            pub generation: u64,
            pub slot: u64,
            pub greet: u32,
            pub _r: u32,
        }
        /// `demux` routing decision: deliver to `slot` (`DX_FINAL` completes oldest `MSG_ASK`), `DX_OUTSTANDING` (first open ask; optional `<= 4096B` fallback), `DX_BROADCAST` (key `1..=128B`), or drop; `DX_RESIGHT` schedules a sighting probe.
        pub struct DemuxRec {
            pub slot: u64,
            pub flags: u32,
            pub _r: u32,
        }
        /// Payload of `piece(FROM_CORE, 0, P_ENDING)`: `reason` = `END_*`.
        pub struct EndingRec {
            pub reason: u32,
            pub _r: u32,
            /// On `END_DRAINING` a fixed hint, not a measure of what is left of the drain: 5000 ms for an upgraded exchange, 3000 ms for a held media call (0 otherwise; older 8-byte prefix decodes as 0).
            pub drain_remaining_ms: u64,
        }
        /// Payload of `piece(FROM_CORE, 0, P_LOW_BALANCE)`: budget limit, remaining micros, and warn threshold percent (1..=100).
        pub struct LowBalanceRec {
            pub limit_micros: u64,
            pub remaining_micros: u64,
            pub warn_at_percent: u32,
            pub _r: u32,
        }
        /// Write `\n`-terminated line bytes to line carrier `carrier` after the answer's store writes commit.
        pub struct EmitRec {
            pub carrier: u64,
        }
        /// Durable paid-work intent (`WORK_OPEN` with `WK_TARGET` + required `WK_LIFETIME` in `1..=RUN_LIFETIME_MAX_S`, `WORK_FIND`, or `WORK_SETTLE`).
        /// Bound to the request's verified principal; invalid lifetime faults the whole answer (`BUSBAR-7116`).
        pub struct WorkRec {
            pub check: u32,
            pub op: u32,
        }
        /// Core-written work answer (`status == 0` on success; `state` = `WORK_LIVE` | `WORK_SETTLED`; tail = `WK_REF`, plus `WK_TARGET` on `FIND`).
        pub struct WorkAns {
            pub check: u32,
            pub status: u32,
            pub state: u32,
            pub _r: u32,
        }
        /// Destination-guard check without dialing (`class` = `egress::*`, `flags` = `JUDGE_RESOLVE` | `JUDGE_REFUSE_PRIVATE`; tail `<= 2048B` UTF-8).
        pub struct JudgeRec {
            pub check: u32,
            pub class: u32,
            pub flags: u32,
            pub _r: u32,
        }
        /// Core-written destination-guard verdict (`DEST_*`; no tail so resolved IPs and rules never leak to the plane).
        pub struct JudgeAns {
            pub check: u32,
            pub verdict: u32,
        }
        /// `D_ROUTE_CALLER` body: route id and caller class (`CALLER_*`).
        pub struct RouteCallerRec {
            pub route: u32,
            pub class: u32,
        }
        /// `D_ROUTE_MEDIA` body: route id, max `RV_ACCEPT` count (`1..=1`), and `MS_*` flags (`_r` = 0).
        pub struct RouteMediaRec {
            pub route: u32,
            pub accepts: u32,
            pub flags: u32,
            pub _r: u32,
        }
        /// `HS_ROUTE` body nested in `D_HEAD_SPAN`: declared route id and `own` (1 uses route's `D_ROUTE_SPAN`).
        pub struct HeadRouteRec {
            pub route: u32,
            pub own: u32,
        }
        /// `D_FACT_KEY` header: fact key in `FACT_KEY_FIRST..=FACT_KEY_LAST` and `FK_*` flags.
        pub struct KeyDeclRec {
            pub key: u32,
            pub flags: u32,
        }
        /// `I_ISSUE_FOR_RESOURCE` header (`flags` = `ISSUE_ONCE?`; `ttl_s` clamped by core).
        pub struct IssueRec {
            pub check: u32,
            pub flags: u32,
            pub ttl_s: u64,
        }
        /// Core-written `I_ISSUED` header (`status == 0` carries opaque credential tail; else generic refusal code).
        pub struct IssuedRec {
            pub check: u32,
            pub status: u32,
            pub expires_at_s: u64,
        }
        /// Admin member-set health query (tail = set name `1..=128B`; disallowed on DATA units; answered in `P_SET`).
        pub struct MemberSetRec {
            pub check: u32,
            pub _r: u32,
        }
        /// Core-written aggregate member-set health snapshot (never exposes per-member state).
        pub struct MemberSetAns {
            pub check: u32,
            pub status: u32,
            pub usable: u32,
            pub _r: u32,
            pub inflight: u64,
            pub trip_count: u64,
        }
        }
        tags {
            /// Client response records: `RESPOND` + `PAIR*` headers, `BODY*` or `MSG*`, optional `TRAILERS` + `PAIR*`, `END`.
            RESPOND = 0x0100;
            BODY = 0x0101;
            END = 0x0102;
            /// Client response trailers (empty body, followed by `PAIR*` immediately before `END`; trailers-only if no body).
            TRAILERS = 0x0148;
            /// Forward intent followed by `W_*` wants (`FACT`/`FACT_TEXT`).
            FORWARD = 0x0103;
            /// Upstream exchange body/end/cut records (`0x0107..=0x0109` retired).
            UP_BODY = 0x0104;
            UP_END = 0x0105;
            UP_CUT = 0x0106;
            /// Additional upstream exchange intent.
            UP_NEW = 0x010A;
            /// Framed duplex messages on exchange 0 (client and upstream).
            MSG = 0x010B;
            UP_MSG = 0x010C;
            /// Core record store intents and `LOOKUP_HIT` input.
            LOOKUP = 0x010D;
            LOOKUP_HIT = 0x010E;
            STORE = 0x010F;
            DELETE = 0x0110;
            /// Push delivery intents (`PUSH_URL` nested in `PUSH` and in a `PUSH_TARGET` set).
            PUSH = 0x0111;
            PUSH_URL = 0x0112;
            /// Optional `$trust` handle (`U32Rec`) nested in `PUSH` or a `PUSH_TARGET` set. Core checks its place and drops it: delivery trusts what `outbound.tls` states for the host.
            PUSH_TRUST = 0x0166;
            /// Plane delivery reference (`1..=128B` UTF-8) nested in `PUSH` (for `ADMIN_PUSH_OUTCOME` or held-push `<ref>.<task>`) or `PUSH_TARGET`.
            PUSH_REF = 0x0167;
            /// Held push target intent (`PushTargetRec`) and `P_PUSH` answer (`PushAns` + ref).
            PUSH_TARGET = 0x0200;
            /// Per-session timer intent.
            WAKE_AT = 0x0113;
            /// `render` refusal input (`RefusalRec` + text).
            REFUSAL = 0x0114;
            /// Upstream exchange carrier override and per-call down-scope (`O_SCOPE` for `STYLE_SCOPE` bindings).
            UP_CARRIER = 0x0116;
            UP_SCOPE = 0x0117;
            /// Core-resolved intents and `FROM_CORE` answers.
            ENTITLE = 0x0119;
            ENTITLE_ANS = 0x011A;
            RENDEZVOUS = 0x011B;
            EX_MSG = 0x011C;
            /// Session lifetime intents.
            DETACH = 0x0123;
            SIGNAL = 0x0124;
            FINISH = 0x0125;
            /// Atomic record commit intent and core-written answer.
            COMMIT = 0x012C;
            COMMITTED = 0x012D;
            /// Trust book sighting, verification, and nested items.
            SIGHT = 0x012E;
            TRUST = 0x012F;
            TRUST_ANS = 0x0130;
            TR_PARTY = 0x0131;
            TR_ITEM = 0x0132;
            TR_CATALOG = 0x0133;
            TR_ITEM_STATE = 0x0134;
            /// `TRUST_VERIFY` nested payload and detached signatures JSON array.
            TR_PAYLOAD = 0x0146;
            TR_SIGNATURES = 0x0147;
            /// Shared upstream channel attach, readiness announcement, and `demux` answer.
            CHANNEL = 0x0135;
            CH_READY = 0x0136;
            DEMUX = 0x0137;
            /// Per-attempt outcome and compliance audit row.
            ATTEMPT = 0x0138;
            AUDIT = 0x0139;
            /// Server-issued anonymous-caller handle (`1..=128B` UTF-8) scoping `LK_CALLER`/`REC_CALLER`/signals/channels.
            /// Must be stated at most once; a conflicting second handle removes anonymous scope for the session.
            HANDLE = 0x0165;
            /// Final usage attribution for a durable work run (nested `WK_REF` + 32B `RU_EVIDENCE`); billed once to run creator.
            RUN_USAGE = 0x0201;
            RU_EVIDENCE = 0x0203;
            /// Run lifetime in seconds (`U32Rec`) nested in `WORK_OPEN` after `WK_TARGET`.
            WK_LIFETIME = 0x0204;
            /// Line-carrier emit and durable work intents/answers (`WK_TARGET <= 512B`, `WK_REF <= 128B`).
            EMIT = 0x0149;
            WORK = 0x014A;
            WORK_ANS = 0x014B;
            WK_TARGET = 0x014C;
            WK_REF = 0x014D;
            /// Core-written `ChainState` following `LK_CHAIN` hits.
            CHAIN_STATE = 0x014E;
            /// Destination-judge intent and core-written answer.
            JUDGE = 0x0151;
            JUDGE_ANS = 0x0152;
            /// Core-written `P_CHANNEL` attachment (`ChanAttach` + `CH_READY` tail).
            CH_ATTACH = 0x0153;
            /// Describe items: declared routes, tick period (`U64Rec`), and plane-owned provider JSON Schema.
            D_ROUTE = 0x0180;
            D_TICK_S = 0x0182;
            D_PROVIDER_SCHEMA = 0x0185;
            /// OpenAPI path fragment for `ROUTE_ADMIN` routes (required iff any route sets `ROUTE_ADMIN`).
            D_ADMIN_OPENAPI = 0x0184;
            /// `RouteHeaderRec` + nested `TEXT` resource kinds for `SCOPE_SELECTED` routes.
            D_ROUTE_RESOURCES = 0x0199;
            /// Required per-route admission (`RouteAdmissionRec` + walk-kind text; validated by `vocab::route1::check`).
            D_ROUTE_ADMISSION = 0x019A;
            /// Optional session lifetime ceiling in whole seconds (`U64Rec`, `1..=u64::MAX / 1e9`).
            D_SESSION_CEILING_S = 0x019C;
            /// Additional scope kind checked via `ENTITLE` outside route admissions (`resource_admission::valid_kind`).
            D_CHECKED_KIND = 0x019D;
            /// Config pointers where core injects `public_url`, caller-upstream names, and reads registrations (`/<key>/*`, max 4).
            D_PUBLIC_URL_PATH = 0x4000;
            D_CALLER_UPSTREAMS_PATH = 0x4001;
            D_UPSTREAM_PATH = 0x4002;
            RESOURCE_ENTRY = 0x0168;
            RESOURCE_DESCRIPTOR = 0x0169;
            RESOURCE_KIND = 0x016A;
            RESOURCE_VALUE = 0x016B;
            RESOURCE_FORWARD = 0x016C;
            RESOURCE_UPSTREAM = 0x016D;
            RESOURCE_SELECTED = 0x0170;
            RESOURCE_ECHO = 0x0171;
            RESOURCE_MEMBER = 0x0173;
            /// Forward binding facts nested in `RESOURCE_FORWARD` (`resource_admission::Forward`).
            RESOURCE_GROUP = 0x017B;
            RESOURCE_PROTOCOL = 0x017C;
            RESOURCE_UPSTREAM_NAME = 0x017D;
            /// Core-written `StreamKindRec` + word delivered in a rendezvous stream's `P_HEAD` piece.
            STREAM_KIND = 0x017E;
            /// Member-set health intent (`MemberSetRec` + set name) and `P_SET` answer (`MemberSetAns`).
            MEMBER_SET_HEALTH = 0x0174;
            MEMBER_SET_HEALTH_ANS = 0x0175;
            /// Open-ended upstream request body on a multiplexed non-message carrier (`UP_MSG` sends body chunks, `UP_END` closes).
            UP_OPEN = 0x0178;
            /// Session-bound credential need and `P_CREDENTIAL` answer.
            CREDENTIAL = 0x0179;
            CREDENTIAL_ANS = 0x017A;
            /// Root config key owned by this plane (`[a-z][a-z0-9_]{0,31}`; at most one).
            D_ROOT_TERM = 0x019E;
            /// Legacy root key migration mapping (nested `AR_FROM` and `AR_INTO`, max 32).
            D_ADOPTS_ROOT = 0x019F;
            AR_FROM = 0x01A0;
            AR_INTO = 0x01A1;
            /// Required per-route caller class (`RouteCallerRec`, one per `D_ROUTE`).
            D_ROUTE_CALLER = 0x01A2;
            /// Capacity name selectable via `W_NEEDS` (`[a-z][a-z0-9_.]{0,63}`, max 32).
            D_WANT_KEY = 0x01A3;
            /// Declared fact key (`KeyDeclRec` + name in `FACT_KEY_FIRST..=FACT_KEY_LAST`, max 64).
            D_FACT_KEY = 0x01A4;
            /// Opt a route into plane-rendered refusals via `render(RENDER_REFUSAL)` (`RouteHeaderRec`).
            D_REFUSAL_ENVELOPE = 0x01A5;
            /// Declared projection field name for `PROJECT_FIELD` (`[a-z][a-z0-9_.]{0,63}`, max 64).
            D_PROJECT_KEY = 0x01A6;
            /// Content document type emitted in `CONTENT` and accepted by `rewrite` (`[a-z0-9][a-z0-9.+-]{0,63}`).
            D_CONTENT_TYPE = 0x01A7;
            /// Resource-scoped credential issuance intent (`IssueRec` + `IR_RESOURCE`, `IR_RECORD?`) and `P_ISSUED` answer.
            I_ISSUE_FOR_RESOURCE = 0x0154;
            I_ISSUED = 0x0155;
            IR_RESOURCE = 0x0156;
            IR_RECORD = 0x0157;
            /// Granted member entry passed to `render(RENDER_CATALOG)`.
            CAT_MEMBER = 0x0158;
            /// Upstream transport protocol selector (`TEXT`, after `UP_CARRIER` or inside `UP_NEW`).
            T_PROTOCOL = 0x0159;
            /// Consent URL (`<= 2048B`) accompanying an `R_CONNECT_REQUIRED` refusal.
            RF_CONNECT_URL = 0x015A;
            /// Request projection pair (`D_PROJECT_KEY` -> `<= 1024B` UTF-8, max 64) under `RQ_PROJECT`.
            PROJECT_FIELD = 0x015B;
            /// Request content document (`<= 4 MiB`, mutually exclusive with `CONVERSATION`) under `RQ_PROJECT`.
            CONTENT = 0x015C;
            /// Output-gate delta document (`<= 4 MiB` of `D_OUTPUT_CONTENT_TYPE`) accompanying client records or `END` under `RQ_OUTPUT`.
            /// Core fails closed if a release window carries no `OUTPUT` or any `OUTPUT_UNREAD`.
            OUTPUT = 0x0176;
            /// Marks client output containing content not represented in `OUTPUT`; causes core to fail closed on the output window.
            OUTPUT_UNREAD = 0x0177;
            /// Legacy usage-class migration mapping (nested `LG_FROM` and `LG_CLASS`, max 64).
            D_LEGACY_CLASS = 0x01A8;
            LG_FROM = 0x01A9;
            LG_CLASS = 0x01AA;
            /// Per-route entry span name (`RouteHeaderRec` + `[a-z][a-z0-9_]{0,31}`; `forward`/`forward_once` reserved).
            D_ROUTE_SPAN = 0x01AB;
            /// Maximum `LK_RETAIN` records kept per instance across all caller scopes (`U64Rec`).
            D_RETAIN_MAX = 0x01AC;
            /// Header-based entry span selection rule (nested `HS_FIELD`, `HS_PREFIX?`, `HS_SPAN?`, `HS_ROUTE+`, max 64).
            D_HEAD_SPAN = 0x01AD;
            HS_FIELD = 0x01AE;
            HS_PREFIX = 0x01AF;
            HS_SPAN = 0x01B0;
            HS_ROUTE = 0x01B1;
            /// Top-level config section required by this plane (`[a-z][a-z0-9_]{0,31}`).
            D_REQUIRES_SECTION = 0x01B2;
            /// Subset of declared usage classes chargeable on a `MONEY_UNIT` route (u32 route + length-prefixed names; empty = unpriced).
            D_ROUTE_CHARGES = 0x01B3;
            /// RFC 8707 resource mount path under `public_url` (`2..=128B`, unreserved segments, no trailing `/`).
            D_MOUNT = 0x01B4;
            /// Output document type for `OUTPUT` (`[a-z0-9][a-z0-9.+-]{0,63}`); absent rejects attached output gates.
            D_OUTPUT_CONTENT_TYPE = 0x01B5;
            /// Opt-in flag (empty body) indicating the plane handles `P_ENDING` and `P_LOW_BALANCE`.
            D_ENDING = 0x01B9;
            /// Allow a Walk route (`U32Rec` route id) to mount even when its configured walk has zero members.
            D_ROUTE_EMPTY_WALK = 0x01BA;
            /// Default `D_PROVIDER_PROTOCOL` word for inline registrations omitting `protocol`.
            D_REGISTRATION_DEFAULT_PROTOCOL = 0x01BB;
            /// Opaque provider-entry `protocol` word served by this plane (`[A-Za-z0-9._-]`, `<= 128B`).
            D_PROVIDER_PROTOCOL = 0x01BC;
            /// Default outbound auth binding for a declared protocol (nested protocol, style, JSON settings `<= 4096B`).
            D_PROTOCOL_AUTH = 0x01BD;
            /// Plane-owned metric label slot/word override (nested `ML_SLOT` and `ML_WORD`).
            D_METRIC_LABEL = 0x01B6;
            ML_SLOT = 0x01B7;
            ML_WORD = 0x01B8;
            /// Opt a route into media/rendezvous sessions (`RouteMediaRec`; default closed).
            D_ROUTE_MEDIA = 0x01C9;
            /// Allowlisted client header name or prefix (`[a-z0-9-]{1,128}` + optional `*`, max 64; fail closed, never lends credential carriers).
            D_HEAD_READ = 0x01CA;
            /// Mark a `CALLER_HOLDER` data route (`U32Rec` route id) as allowed to invoke `I_ISSUE_FOR_RESOURCE` (pre-money quota check).
            D_ROUTE_ISSUES = 0x01CB;
            /// Caller-supplied upstream credential header carrier per protocol (`auth::CarrierRec` + protocol, `DC_FIELD`, `DC_SCHEME?`; max `CALLER_CARRIERS_PER_PROTOCOL`).
            D_PROTOCOL_CALLER_CARRIER = 0x01CD;
            /// Opt-in flag (empty body) enabling in-memory held push targets (`PUSH_TARGET` and held `PUSH`).
            D_HELD_PUSH = 0x01CE;
            /// Allowlisted top-level JSON key accepted in `rewrite` (`[A-Za-z][A-Za-z0-9_-]{0,63}`, max `REWRITE_KEYS_MAX`; fail closed).
            D_REWRITE_KEY = 0x01CF;
            /// RFC 6901 pointer to member groups (`/<key>/*`, max 4) for core group settings.
            D_GROUP_PATH = 0x4003;
            /// Config pointer where core injects per-route auth carrier/challenge metadata before schema/check/open.
            D_ROUTE_AUTH_PATH = 0x4004;
        }
        consts {
            REQUIRED: u64 = 0b1111;
            FROM_CLIENT: u32 = 1;
            FROM_UPSTREAM: u32 = 2;
            FROM_CORE: u32 = 3;
            /// Piece flags for client/upstream exchanges (`P_HEAD`..`P_FIN`). Withholding `END` after response start cuts the stream without faulting the plugin.
            P_HEAD: u32 = 1;
            P_BODY: u32 = 2;
            P_END: u32 = 4;
            P_TRAILERS: u32 = 8;
            P_ERROR: u32 = 16;
            P_TEXT: u32 = 32;
            P_BINARY: u32 = 64;
            P_FIN: u32 = 128;
            /// `FROM_CORE` piece flags (`P_LOOKUP`..`P_JUDGED`).
            P_LOOKUP: u32 = 0x100;
            P_STORE_FAILED: u32 = 0x200;
            P_TIMER: u32 = 0x400;
            P_ENTITLE: u32 = 0x800;
            P_RENDEZVOUS: u32 = 0x1000;
            P_RV_FAILED: u32 = 0x2000;
            /// Retired `FROM_CORE` bits kept only to prevent reuse; core never sets them.
            P_MINTED: u32 = 0x4000;
            P_SIGNED: u32 = 0x8000;
            P_CONNECT: u32 = 0x1_0000;
            P_SIGNAL: u32 = 0x2_0000;
            P_CLIENT_GONE: u32 = 0x4_0000;
            P_COMMITTED: u32 = 0x8_0000;
            P_TRUST: u32 = 0x10_0000;
            P_CHANNEL: u32 = 0x20_0000;
            /// `P_OBSERVED` is retired (never set); `P_EXHAUSTED`/`P_WORK`/`P_JUDGED` deliver walk exhaustion and intent answers.
            P_OBSERVED: u32 = 0x40_0000;
            P_EXHAUSTED: u32 = 0x80_0000;
            P_WORK: u32 = 0x100_0000;
            P_JUDGED: u32 = 0x200_0000;
            /// `Target.flags`: sighting probe (`probe` lists items, `end` answers `SIGHT`).
            TGT_SIGHT: u32 = 1;
            /// `Target.flags`: attempt presents the caller's own credential.
            TGT_CALLER_OWNED: u32 = 2;
            FWD_STREAM: u32 = 1;
            /// `PlaneReq.flags`: `RQ_PROJECT` (emit projection/content), `RQ_RECOVERY` (durable work poll), `RQ_AFFINITY` (emit `W_STICKY`).
            RQ_PROJECT: u32 = 1;
            RQ_RECOVERY: u32 = 2;
            RQ_AFFINITY: u32 = 4;
            /// `PlaneReq.flags`: output gate active on this unit; emit `OUTPUT` with client records/END.
            RQ_OUTPUT: u32 = 8;
            /// `PlaneReq.flags`: request body is lent past `request` via `plane::hold_body` (`SVC_HOLD_BODY`/`SVC_RELEASE_BODY`).
            RQ_BODY_HELD: u32 = 16;
            /// Host service IDs for zero-copy held request bodies.
            SVC_HOLD_BODY: u64 = 0x0006_0000_0001;
            SVC_RELEASE_BODY: u64 = 0x0006_0000_0002;
            /// Vocabulary fingerprints referenced by the plane contract.
            USES_ROUTE: u64 = crate::vocab::route1::FP;
            USES_HEAD: u64 = crate::vocab::head1::FP;
            USES_IDENTITY: u64 = crate::vocab::identity1::FP;
            USES_CONVERSATION: u64 = crate::vocab::conversation1::FP;
            /// Upstream carrier kinds (`1..=3` retired and refused).
            CARRIER_DEFAULT: u32 = 0;
            CARRIER_DATAGRAM: u32 = 4;
            CARRIER_STDIO: u32 = 5;
            CH_PER_CALLER: u32 = 1;
            CH_SERIAL: u32 = 2;
            CH_FRAME_NONE: u32 = 0;
            CH_FRAME_NDJSON: u32 = 1;
            CH_FRAME_SSE: u32 = 2;
            DX_RESIGHT: u32 = 1;
            DX_OUTSTANDING: u32 = 2;
            DX_BROADCAST: u32 = 4;
            DX_FINAL: u32 = 8;
            MAX_FANOUT: u32 = 4_096;
            TRUST_SERVES: u32 = 1;
            TRUST_STATE: u32 = 2;
            TS_APPROVED: u32 = 1;
            TS_SIGHTED: u32 = 2;
            /// Verify detached signatures against core's counterparty root.
            TRUST_VERIFY: u32 = 3;
            SIGNED_VERIFIED: u32 = 0;
            SIGNED_NONE: u32 = 1;
            SIGNED_TOO_MANY: u32 = 2;
            SIGNED_MALFORMED_HEADER: u32 = 3;
            SIGNED_ALGORITHM: u32 = 4;
            SIGNED_CRITICAL: u32 = 5;
            SIGNED_MALFORMED_SIGNATURE: u32 = 6;
            SIGNED_NOT_BY_ROOT: u32 = 7;
            SIGNED_MALFORMED_ROOT: u32 = 8;
            DISTRUST_NONE: u32 = 0;
            DISTRUST_UNKNOWN: u32 = 1;
            DISTRUST_UNSIGHTED: u32 = 2;
            DISTRUST_QUARANTINED: u32 = 3;
            DISTRUST_NOT_APPROVED: u32 = 4;
            DISTRUST_CHANGED: u32 = 5;
            DISTRUST_UNKNOWN_ITEM: u32 = 6;
            /// Outbound credential mode (`DEFAULT` uses core-resolved binding; `NONE` omits credentials; `2` retired/fault).
            OUTBOUND_DEFAULT: u32 = 0;
            OUTBOUND_NONE: u32 = 1;
            /// Duplex message flags (`MSG_ASK` valid only on `CHANNEL`; `MSG_FLUSH`/`MSG_PACED` only on rendezvous media streams).
            MSG_TEXT: u32 = 1;
            MSG_BINARY: u32 = 2;
            MSG_FIN: u32 = 4;
            MSG_ASK: u32 = 8;
            MSG_FLUSH: u32 = 16;
            MSG_PACED: u32 = 32;
            SK_MEDIA: u32 = 1;
            SK_CHANNEL: u32 = 2;
            LK_PREFIX: u32 = 1;
            LK_CALLER: u32 = 2;
            LK_CHAIN: u32 = 4;
            LK_RETAIN: u32 = 8;
            RENDER_REFUSAL: u32 = 1;
            RENDER_CATALOG: u32 = 2;
            RV_ACCEPT: u32 = 1;
            RV_REMOTE: u32 = 2;
            /// Describe fact bits (`1..=3` retired and refused by loader).
            FB_PROBES: u64 = 1;
            FB_RETIRED: u64 = 1 << 3;
            /// Plane implements pure `channel` preparation for admitted `SCOPE_SELECTED` command channels.
            FB_CHANNEL_OPEN: u64 = 1 << 4;
            /// Breaker cells only bench on full trip; sub-threshold transient failures do not arm cooldowns.
            FB_TRIP_ONLY: u64 = 1 << 5;
            RESOURCE_INVENTORY: u32 = 1;
            RESOURCE_SELECT: u32 = 2;
            /// Forward want: client requested a chunked reply.
            W_STREAM: u32 = 0x101;
            /// Retired want/fact/constant numbers kept to prevent accidental reuse.
            RETIRED_VALUES: &[(&str, u32)] = &[
                ("W_MODEL", 0x100),
                ("W_MAX_TOKENS", 0x103),
                ("W_CAPABILITY", 0x102),
                ("W_AFFINITY", 0x105),
                ("F_MEMBER", 0x200),
                ("F_TASK_ID", 0x206),
                ("F_UPSTREAM_REQUEST_ID", 0x208),
                ("F_UPSTREAM_STATUS", 0x209),
                ("UNIT_TOKENS", 2),
                ("SRC_ESTIMATED", 2),
                ("SRC_FLOOR", 3),
                ("FB_ATTEMPT_USAGE", 1 << 1),
                ("FB_PREPARED_ESTIMATES", 1 << 2),
                ("D_UPSTREAM_CARRIER", 0x01CC),
            ];
            /// Forward want: pin walk exclusively to the named configured upstream (no reroute).
            W_UPSTREAM: u32 = 0x104;
            /// Protocol facts (`F_NAMED_UNIT` = opaque operation name; `F_PROBE_OK` = 1 on healthy probe).
            F_NAMED_UNIT: u32 = 0x207;
            F_PROBE_OK: u32 = 0x20B;
            /// Cross-protocol translation facts (both `D_PROVIDER_PROTOCOL` words, stated together).
            F_TRANSLATION_FROM: u32 = 0x20C;
            F_TRANSLATION_TO: u32 = 0x20D;
            /// Attempt verdicts (`RETRY`/`HARD`/`DECLINE` must not emit to-client records).
            ATT_OK: u32 = 1;
            ATT_RETRY: u32 = 2;
            ATT_HARD: u32 = 3;
            ATT_RELAY: u32 = 4;
            ATT_DECLINE: u32 = 5;
            /// Failure classes mapped by core's breaker table (`AUTH`/`BILLING` only bench operator-credentialed attempts).
            FC_NONE: u32 = 0;
            FC_CLIENT: u32 = 1;
            FC_AUTH: u32 = 2;
            FC_RATE_LIMIT: u32 = 3;
            FC_CONTEXT_LENGTH: u32 = 4;
            FC_BILLING: u32 = 5;
            FC_OVERLOADED: u32 = 6;
            FC_SERVER: u32 = 7;
            FC_TIMEOUT: u32 = 8;
            FC_PROTOCOL: u32 = 9;
            FC_CONTENT_POLICY: u32 = 10;
            AUDIT_APPLIED: u32 = 1;
            AUDIT_REJECTED: u32 = 2;
            AUDIT_DEGRADED: u32 = 3;
            WORK_OPEN: u32 = 1;
            WORK_FIND: u32 = 2;
            WORK_SETTLE: u32 = 3;
            WORK_LIVE: u32 = 1;
            WORK_SETTLED: u32 = 2;
            /// Maximum `WK_LIFETIME` accepted by `WORK_OPEN` (30 days).
            RUN_LIFETIME_MAX_S: u32 = 2_592_000;
            JUDGE_RESOLVE: u32 = 1;
            JUDGE_REFUSE_PRIVATE: u32 = 2;
            DEST_ALLOWED: u32 = 0;
            DEST_SCHEME: u32 = 1;
            DEST_NO_HOST: u32 = 2;
            DEST_METADATA: u32 = 3;
            DEST_OBFUSCATED: u32 = 4;
            DEST_INTERNAL: u32 = 5;
            DEST_PLAINTEXT: u32 = 6;
            DEST_UNRESOLVABLE: u32 = 7;
            DEST_NO_ADDRESSES: u32 = 8;
            ADMIN_CATALOG: u32 = 1;
            ADMIN_HYDRATE: u32 = 2;
            ADMIN_TICK: u32 = 3;
            ADMIN_CARRIER_END: u32 = 4;
            /// Queued `PUSH` terminal outcome (`U32Rec(PUSH_*)` + `TEXT(PUSH_REF)`).
            ADMIN_PUSH_OUTCOME: u32 = 5;
            PUSH_DELIVERED: u32 = 1;
            PUSH_REFUSED: u32 = 2;
            PUSH_FAILED: u32 = 3;
            PUSH_EXPIRED: u32 = 4;
            /// Held push delete flag (`0` = SET) and `FROM_CORE` push-answer piece flag.
            PT_DELETE: u32 = 1;
            P_PUSH: u32 = 0x8000_0000;
            M_REQUEST: u64 = 1 << 0;
            M_UPSTREAM: u64 = 1 << 1;
            M_PIECE: u64 = 1 << 2;
            M_END: u64 = 1 << 3;
            M_REWRITE: u64 = 1 << 4;
            M_RENDER: u64 = 1 << 5;
            M_ADMIN: u64 = 1 << 6;
            M_PROBE: u64 = 1 << 7;
            M_DEMUX: u64 = 1 << 8;
            M_SELECT_RESOURCES: u64 = 1 << 9;
            M_CHANNEL: u64 = 1 << 10;
            /// Route caller classes (`HOLDER` verified, `ANYONE` verified or anonymous, `SIGNED` auth-bound, `PUBLIC` unverified).
            CALLER_HOLDER: u32 = 1;
            CALLER_ANYONE: u32 = 2;
            CALLER_SIGNED: u32 = 3;
            CALLER_PUBLIC: u32 = 4;
            MS_REMOTE: u32 = 1;
            MS_MIRROR_ONLY: u32 = 2;
            ISSUE_ONCE: u32 = 1;
            MAX_ISSUED_RECORD: u64 = 65_536;
            P_ISSUED: u32 = 0x400_0000;
            P_SET: u32 = 0x800_0000;
            /// Core-initiated session termination notice (`EndingRec`; sent once to `D_ENDING` planes for final client records).
            P_ENDING: u32 = 0x1000_0000;
            /// Budget warning notice (`LowBalanceRec`; sent once per threshold crossing to `D_ENDING` planes).
            P_LOW_BALANCE: u32 = 0x2000_0000;
            /// `CREDENTIAL_ANS` results delivered in intent order on exchange 0.
            P_CREDENTIAL: u32 = 0x4000_0000;
            END_BUDGET_EXHAUSTED: u32 = 1;
            END_DRAINING: u32 = 2;
            END_REVOKED: u32 = 3;
            END_DEADLINE: u32 = 4;
            /// Output gate rejected or failed closed on the session's client output.
            END_POLICY_BLOCKED: u32 = 5;
            /// `KeyDeclRec.flags`: `FK_TEXT` (string fact), `FK_LABEL` (export/audit attribute), `FK_CORE_*` (core-populated attributes).
            FK_TEXT: u32 = 1;
            FK_LABEL: u32 = 2;
            FK_CORE_SERVED: u32 = 4;
            FK_CORE_NAMED: u32 = 8;
            FACT_KEY_FIRST: u32 = 0x300;
            FACT_KEY_LAST: u32 = 0x3FF;
            /// Forward wants: member name, repeatable `<want-key>=<u64>` capacity constraints, and sticky-routing key (`<= 256B`).
            W_MEMBER: u32 = 0x106;
            W_NEEDS: u32 = 0x107;
            W_STICKY: u32 = 0x108;
            /// Operator-only sighting fetch want (paired with `FORWARD` + `W_UPSTREAM` on `ROUTE_ADMIN`; refused on non-admin sessions).
            W_SIGHT: u32 = 0x109;
            FC_RETRY_ELSEWHERE: u32 = 11;
            FC_MEMBER_DOWN: u32 = 12;
        }
        // Retired tag numbers; never reuse (rejected in describe and answers).
        retired {
            0x0107, 0x0108, 0x0109, 0x0115, 0x011D, 0x011E, 0x0121, 0x0122, 0x0126, 0x0127, 0x0128,
            0x0129, 0x014F, 0x0150, 0x016E, 0x016F, 0x0172, 0x0181, 0x0186, 0x0187, 0x0188, 0x0189,
            0x018A, 0x018B, 0x018C, 0x018D, 0x018E, 0x019B,
            0x011F, 0x0120, 0x012A, 0x012B,
            0x013B, 0x013C, 0x013D, 0x013E, 0x013F, 0x0140, 0x0141, 0x0142, 0x0143, 0x0144, 0x0145,
            0x0160, 0x0161, 0x0162, 0x0163, 0x0164, 0x0198,
            0x01CC,
            0x0118, 0x0202, 0x013A, 0x0183, 0x01C8,
        }
        added {
            tags {
                /// Empty marker immediately after `H_PATH` indicating an origin-relative path validated by `origin_path_ok`.
                UP_ORIGIN_PATH = 0x0205, since = 2, absent = not_stated;
                /// Opt-in describe flag (empty body): plane handles `RQ_INLINE_TARGET` + `CANDIDATE_TARGET`
                /// in `request` and coalesced `P_HEAD | P_BODY` framing in `piece`.
                D_SINGLE_ASK = 0x01D0, since = 4, absent = not_stated;
                /// Empty marker in `request` (inline upstream) or `upstream`: upstream exchange 0 request body
                /// is byte-identical to the client request body (skips FFI body copy and host `memcmp`).
                UP_BODY_UNCHANGED = 0x0206, since = 4, absent = not_stated;
                /// Empty marker in `piece(FROM_UPSTREAM)`: client response body is byte-identical to the
                /// upstream response body slice handed to this `piece` call (skips FFI body copy).
                CL_BODY_UNCHANGED = 0x0207, since = 4, absent = not_stated;
                /// Host-written candidate target record inside `PlaneReq.identity` when `RQ_INLINE_TARGET` is set.
                CANDIDATE_TARGET = 0x0208, since = 4, absent = not_stated;
                /// Empty terminal marker in `request` or `piece`: all final records have been emitted and
                /// the session slot is retired inside this call (skips `end` and `cancel`).
                FINISH_CLOSED = 0x0209, since = 4, absent = not_stated;
                /// Opt-in describe flag (empty body): plane may emit core 2.3 `ANSWER_SLAB` (`0x0063`) answers.
                D_ANSWER_SLAB = 0x01D1, since = 5, absent = not_stated;
                /// Raw JSON manifest document emitted inside `SIGHT` (core canonicalizes via RFC 8785 JCS and hashes with SHA-256).
                TR_MANIFEST_DOC = 0x020A, since = 6, absent = not_stated;
                /// Named raw JSON manifest item emitted inside `SIGHT` (`PAIR(name, raw_json)`; core canonicalizes via RFC 8785 JCS and hashes with SHA-256).
                TR_MANIFEST_ITEM = 0x020B, since = 6, absent = not_stated;
            }
            consts {
                /// Forward want (`FACT_TEXT`): restrict walk candidates to members served by the named configured provider.
                W_PROVIDER: u32 = 0x10A, since = 3;
                /// `FACT_TEXT` (`1..=MEMBER_REFUSAL_MAX`): upstream `Bearer` challenge reported beside `ATTEMPT(..., FC_AUTH)` for `STYLE_CALLER | STYLE_CHALLENGE` bindings.
                F_MEMBER_REFUSAL: u32 = 0x20E, since = 4;
                /// `ChanRec.flags` hold attachment: keeps a `CARRIER_DEFAULT` channel open for `demux` broadcasts without taking a slot or writing (`EX_MSG` faults).
                CH_WATCH: u32 = 4, since = 4;
                /// `FACT` (`1` = pending, `0`/absent = none): flushes the held output-gate window immediately so a relayed caller-ask reaches the client.
                F_ASK_PENDING: u32 = 0x20F, since = 4;
                /// `PlaneReq.flags`: `PlaneReq.identity` carries a `CANDIDATE_TARGET` record for single-ask inline upstream formatting.
                RQ_INLINE_TARGET: u32 = 32, since = 4;
                /// Describe fact bit: plane implements rev 6 verify-on-call manifest sighting via `probe(TGT_SIGHT)` and `SIGHT`.
                FB_VERIFY_MANIFEST: u64 = 0x80, since = 6;
                /// `SightRec.flags`: `SIGHT` tail carries raw JSON manifest records (`TR_MANIFEST_DOC` / `TR_MANIFEST_ITEM`) for core JCS + SHA-256 hashing.
                SIGHT_RAW_JSON: u32 = 1, since = 6;
                /// `SightRec.flags`: upstream sighting was unreachable or stale; core marks the counterparty stale without overwriting last-seen digests.
                SIGHT_STALE: u32 = 2, since = 6;
                /// `AttemptRec.class`: retryable upstream payment/auth challenge (e.g. HTTP 402/401) that triggers outbound challenge retry without tripping the member breaker.
                FC_CHALLENGE: u32 = 13, since = 6;
            }
        }
        /// Handle an inbound client request (or recovery/line request); answer with local response, `FORWARD` + wants, or core intents.
        sync open fn request(&self, h: &Host, req: &PlaneReq<'_>, body: Bytes<'_>, out: &mut Out<'_>) -> Result<Session, Fail>;
        /// Encode upstream exchange 0 for one walk attempt, or answer `ATTEMPT(ATT_DECLINE, class)` to skip without dialing.
        sync fn upstream(&self, h: &Host, s: &mut Session, target: &Target<'_>, out: &mut Out<'_>) -> Result<(), Fail>;
        /// Process bytes or core events for `exchange`; supports deferred `FORWARD` once from `FROM_CORE` (and post-response on held rendezvous).
        sync fn piece(&self, h: &Host, s: &mut Session, from: u32, exchange: u32, flags: u32, bytes: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail>;
        /// Finalize a completed session, emitting terminal facts/usage/audit/store/push/emit records.
        sync end fn end(&self, h: &Host, s: Session, out: &mut Out<'_>) -> Result<(), Fail>;
        /// Apply a hook's validated `REWRITE` JSON object (keys restricted to `D_REWRITE_KEY`) to the session's request before `upstream`.
        sync fn rewrite(&self, h: &Host, s: &mut Session, conversation: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, s, conversation, out); Err(crate::fail::Fail::unsupported()) }
        /// Sessionlessly render a core refusal (`RENDER_REFUSAL`) or member catalog (`RENDER_CATALOG`) in the client's protocol.
        sync fn render(&self, h: &Host, req: &PlaneReq<'_>, what: u32, arg: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, req, what, arg, out); Err(crate::fail::Fail::unsupported()) }
        /// Cold-path maintenance (`ADMIN_CATALOG`, `ADMIN_HYDRATE`, `ADMIN_TICK`, `ADMIN_CARRIER_END`, `ADMIN_PUSH_OUTCOME`).
        async fn admin(&self, h: &'static Host, op: u32, arg: ChainBytes) -> Result<Reply, Fail> { let _ = (h, op, arg); Err(crate::fail::Fail::unsupported()) }
        /// Health or sighting (`TGT_SIGHT`) probe opening a session and encoding a minimal upstream check.
        sync open fn probe(&self, h: &Host, target: &Target<'_>, out: &mut Out<'_>) -> Result<Session, Fail> { let _ = (h, target, out); Err(crate::fail::Fail::unsupported()) }
        /// Purely route a framed inbound channel message to a slot, `DX_OUTSTANDING`, `DX_BROADCAST`, or drop.
        sync fn demux(&self, h: &Host, key: Str<'_>, message: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, key, message, out); Err(crate::fail::Fail::unsupported()) }

        /// Pure, sessionless resource inventory (`RESOURCE_INVENTORY`) or request selection (`RESOURCE_SELECT`).
        sync fn select_resources(&self, h: &Host, mode: u32, req: &PlaneReq<'_>, body: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, mode, req, body, out); Err(crate::fail::Fail::unsupported()) }

        /// Pure preparation of an admitted command channel (`CHANNEL` + non-effectful facts only; host admission grants authority).
        sync fn channel(&self, h: &Host, s: &mut Session, target: &Target<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, s, target, out); Err(crate::fail::Fail::unsupported()) }

        extras {
            /// Plane-specific `Describe` helper methods.
            pub trait DescribeExt {
                /// Declare registration map pointer (`D_UPSTREAM_PATH`, RFC 6901 ending in `/*`).
                fn upstream_path(&mut self, pointer: &'static str) -> &mut Self;
                /// Declare config pointer where core injects `public_url` (`D_PUBLIC_URL_PATH`).
                fn public_url_path(&mut self, pointer: &'static str) -> &mut Self;
                /// Declare config pointer where core injects caller-upstream binding facts (`D_CALLER_UPSTREAMS_PATH`).
                fn caller_upstreams_path(&mut self, pointer: &'static str) -> &mut Self;
                /// Declare config pointer where core injects per-route auth metadata (`D_ROUTE_AUTH_PATH`).
                fn route_auth_path(&mut self, pointer: &'static str) -> &mut Self;
                /// Declare default outbound auth binding (`D_PROTOCOL_AUTH`) for a served protocol word.
                fn protocol_auth(&mut self, word: &str, style: &str, settings_json: &str) -> &mut Self;
            }

            impl DescribeExt for crate::plugin::Describe<'_> {
                fn upstream_path(&mut self, pointer: &'static str) -> &mut Self {
                    self.item_text(tag::D_UPSTREAM_PATH, pointer)
                }
                fn public_url_path(&mut self, pointer: &'static str) -> &mut Self {
                    self.item_text(tag::D_PUBLIC_URL_PATH, pointer)
                }
                fn caller_upstreams_path(&mut self, pointer: &'static str) -> &mut Self {
                    self.item_text(tag::D_CALLER_UPSTREAMS_PATH, pointer)
                }
                fn route_auth_path(&mut self, pointer: &'static str) -> &mut Self {
                    self.item_text(tag::D_ROUTE_AUTH_PATH, pointer)
                }
                fn protocol_auth(&mut self, word: &str, style: &str, settings_json: &str) -> &mut Self {
                    use crate::records::Writer;
                    self.item_nested(tag::D_PROTOCOL_AUTH, |n| {
                        n.put_text(crate::records::tag::TEXT, word)?;
                        n.put_text(crate::records::tag::TEXT, style)?;
                        n.put_text(crate::records::tag::TEXT, settings_json)
                    })
                }
            }

            /// Validate a `D_HEAD_READ` header name or prefix (`[a-z0-9-]{1,128}` with optional trailing `*`).
            pub fn head_read_ok(name: &str) -> bool {
                let b = name.as_bytes();
                let stem = b.strip_suffix(b"*").unwrap_or(b);
                (1..=128).contains(&stem.len())
                    && stem
                        .iter()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
            }

            /// Emit one `D_HEAD_READ` describe item.
            pub fn head_read(d: &mut crate::plugin::Describe<'_>, name: &str) {
                d.item(tag::D_HEAD_READ, name.as_bytes());
            }

            pub const W_PROVIDER_SINCE: u32 = ADDED_CONST_SINCE[0];
            pub const F_MEMBER_REFUSAL_SINCE: u32 = ADDED_CONST_SINCE[1];
            pub const MEMBER_REFUSAL_MAX: usize = 8192;
            pub const CH_WATCH_SINCE: u32 = ADDED_CONST_SINCE[2];
            pub const CH_BODY_MAX: usize = 65_536;
            pub const F_ASK_PENDING_SINCE: u32 = ADDED_CONST_SINCE[3];
            pub const RQ_INLINE_TARGET_SINCE: u32 = ADDED_CONST_SINCE[4];
            pub const FB_VERIFY_MANIFEST_SINCE: u32 = ADDED_CONST_SINCE[5];
            pub const SIGHT_RAW_JSON_SINCE: u32 = ADDED_CONST_SINCE[6];
            pub const SIGHT_STALE_SINCE: u32 = ADDED_CONST_SINCE[7];
            pub const FC_CHALLENGE_SINCE: u32 = ADDED_CONST_SINCE[8];

            /// Emit `D_SINGLE_ASK` to opt into single-ask request (`RQ_INLINE_TARGET`) and
            /// coalesced response (`P_HEAD | P_BODY | P_END`) framing.
            pub fn single_ask(d: &mut crate::plugin::Describe<'_>) {
                d.item(tag::D_SINGLE_ASK, &[]);
            }

            /// Emit `D_ANSWER_SLAB` to opt into core 2.3 `ANSWER_SLAB` (`0x0063`) answers.
            #[cfg(feature = "answer-slab")]
            pub fn answer_slab(d: &mut crate::plugin::Describe<'_>) {
                d.item(tag::D_ANSWER_SLAB, &[]);
            }

            /// Zero-alloc borrowed view of a host-provided `CANDIDATE_TARGET` record carried in
            /// `PlaneReq.identity` when `RQ_INLINE_TARGET` is set.
            #[derive(Clone, Copy, Debug, PartialEq, Eq)]
            pub struct CandidateTarget<'a> {
                pub attempt: u32,
                pub flags: u32,
                pub protocol: &'a str,
                pub member: &'a str,
                pub base_path: &'a str,
                pub upstream: &'a str,
                pub provider: &'a str,
                params_raw: &'a [u8],
                params_count: u16,
            }

            impl<'a> CandidateTarget<'a> {
                /// Borrowed iterator over the candidate target's `(name, value)` parameters.
                pub fn params(&self) -> CandidateParams<'a> {
                    CandidateParams {
                        rest: self.params_raw,
                        remaining: usize::from(self.params_count),
                    }
                }
            }

            /// Exact-size iterator over parameters inside a validated [`CandidateTarget`].
            #[derive(Clone, Debug)]
            pub struct CandidateParams<'a> {
                rest: &'a [u8],
                remaining: usize,
            }

            impl<'a> Iterator for CandidateParams<'a> {
                type Item = (&'a str, &'a [u8]);
                fn next(&mut self) -> Option<Self::Item> {
                    if self.remaining == 0 {
                        return None;
                    }
                    let nlen = usize::from(u16::from_le_bytes(self.rest.get(..2)?.try_into().ok()?));
                    let vlen = usize::try_from(u32::from_le_bytes(self.rest.get(2..6)?.try_into().ok()?)).ok()?;
                    let rest = self.rest.get(6..)?;
                    let (name_b, rest) = rest.split_at_checked(nlen)?;
                    let (val, rest) = rest.split_at_checked(vlen)?;
                    let name = core::str::from_utf8(name_b).ok()?;
                    self.rest = rest;
                    self.remaining -= 1;
                    Some((name, val))
                }
                fn size_hint(&self) -> (usize, Option<usize>) {
                    (self.remaining, Some(self.remaining))
                }
            }

            impl ExactSizeIterator for CandidateParams<'_> {}

            /// Encodes `target` as a `CANDIDATE_TARGET` record into `w` (24-byte LE header +
            /// UTF-8 field slices + optional length-prefixed param pairs).
            pub fn encode_candidate_target(
                w: &mut impl crate::records::Writer,
                target: &Target<'_>,
            ) -> Result<(), crate::records::Full> {
                use crate::records::Full;
                let protocol = target.protocol.get().as_bytes();
                let member = target.member.get().as_bytes();
                let base_path = target.base_path.get().as_bytes();
                let upstream = target.upstream.get().as_bytes();
                let provider = target.provider.get().as_bytes();
                let params = target.params.get();
                let mut hdr = [0u8; 24];
                hdr[0..4].copy_from_slice(&target.attempt.to_le_bytes());
                hdr[4..8].copy_from_slice(&target.flags.to_le_bytes());
                hdr[8..10].copy_from_slice(&u16::try_from(protocol.len()).map_err(|_| Full)?.to_le_bytes());
                hdr[10..12].copy_from_slice(&u16::try_from(member.len()).map_err(|_| Full)?.to_le_bytes());
                hdr[12..14].copy_from_slice(&u16::try_from(base_path.len()).map_err(|_| Full)?.to_le_bytes());
                hdr[14..16].copy_from_slice(&u16::try_from(upstream.len()).map_err(|_| Full)?.to_le_bytes());
                hdr[16..20].copy_from_slice(&u32::try_from(provider.len()).map_err(|_| Full)?.to_le_bytes());
                hdr[20..22].copy_from_slice(&u16::try_from(params.len()).map_err(|_| Full)?.to_le_bytes());
                if params.is_empty() {
                    return w.put_parts(
                        tag::CANDIDATE_TARGET,
                        &[&hdr, protocol, member, base_path, upstream, provider],
                    );
                }
                let mut pbuf = Vec::new();
                for pair in params {
                    let nb = pair.name.get().as_bytes();
                    let vb = pair.value.get();
                    pbuf.extend_from_slice(&u16::try_from(nb.len()).map_err(|_| Full)?.to_le_bytes());
                    pbuf.extend_from_slice(&u32::try_from(vb.len()).map_err(|_| Full)?.to_le_bytes());
                    pbuf.extend_from_slice(nb);
                    pbuf.extend_from_slice(vb);
                }
                w.put_parts(
                    tag::CANDIDATE_TARGET,
                    &[&hdr, protocol, member, base_path, upstream, provider, &pbuf],
                )
            }

            /// Decodes a `CANDIDATE_TARGET` record body into a zero-alloc [`CandidateTarget`].
            pub fn decode_candidate_target(bytes: &[u8]) -> Option<CandidateTarget<'_>> {
                let hdr = bytes.get(..24)?;
                let attempt = u32::from_le_bytes(hdr[0..4].try_into().ok()?);
                let flags = u32::from_le_bytes(hdr[4..8].try_into().ok()?);
                let protocol_len = usize::from(u16::from_le_bytes(hdr[8..10].try_into().ok()?));
                let member_len = usize::from(u16::from_le_bytes(hdr[10..12].try_into().ok()?));
                let base_path_len = usize::from(u16::from_le_bytes(hdr[12..14].try_into().ok()?));
                let upstream_len = usize::from(u16::from_le_bytes(hdr[14..16].try_into().ok()?));
                let provider_len = usize::try_from(u32::from_le_bytes(hdr[16..20].try_into().ok()?)).ok()?;
                let params_count = u16::from_le_bytes(hdr[20..22].try_into().ok()?);
                let reserved = u16::from_le_bytes(hdr[22..24].try_into().ok()?);
                if reserved != 0 {
                    return None;
                }
                let rest = &bytes[24..];
                let (protocol_b, rest) = rest.split_at_checked(protocol_len)?;
                let (member_b, rest) = rest.split_at_checked(member_len)?;
                let (base_path_b, rest) = rest.split_at_checked(base_path_len)?;
                let (upstream_b, rest) = rest.split_at_checked(upstream_len)?;
                let (provider_b, params_raw) = rest.split_at_checked(provider_len)?;
                let protocol = core::str::from_utf8(protocol_b).ok()?;
                let member = core::str::from_utf8(member_b).ok()?;
                let base_path = core::str::from_utf8(base_path_b).ok()?;
                let upstream = core::str::from_utf8(upstream_b).ok()?;
                let provider = core::str::from_utf8(provider_b).ok()?;
                let mut check = params_raw;
                for _ in 0..params_count {
                    let nlen = usize::from(u16::from_le_bytes(check.get(..2)?.try_into().ok()?));
                    let vlen = usize::try_from(u32::from_le_bytes(check.get(2..6)?.try_into().ok()?)).ok()?;
                    let rem = check.get(6..)?;
                    let (nb, rem) = rem.split_at_checked(nlen)?;
                    core::str::from_utf8(nb).ok()?;
                    let (_, rem) = rem.split_at_checked(vlen)?;
                    check = rem;
                }
                if !check.is_empty() {
                    return None;
                }
                Some(CandidateTarget {
                    attempt,
                    flags,
                    protocol,
                    member,
                    base_path,
                    upstream,
                    provider,
                    params_raw,
                    params_count,
                })
            }

            /// Splits a `piece(FROM_UPSTREAM)` payload carrying `P_HEAD` into `(head_records, body)`.
            /// When `P_BODY` is also set, `bytes` is framed as `[head_len: u32 LE][head_records][body]`;
            /// when `P_BODY` is unset, `bytes` is `head_records` directly and `body` is empty.
            pub fn split_head_body(flags: u32, bytes: &[u8]) -> Option<(&[u8], &[u8])> {
                if flags & P_HEAD == 0 {
                    return None;
                }
                if flags & P_BODY == 0 {
                    return Some((bytes, &[]));
                }
                let head_len = usize::try_from(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?)).ok()?;
                bytes.get(4..)?.split_at_checked(head_len)
            }

            /// Validate an origin-relative path (`UP_ORIGIN_PATH`): starts with `/`, printable ASCII,
            /// no `\`, `#`, `//`, `..`, dot segments (including `%2e`), or encoded `%2f`/`%5c` in path.
            pub fn origin_path_ok(target: &[u8]) -> bool {
                if target.first() != Some(&b'/') {
                    return false;
                }
                let (mut prev, mut in_query, mut seg_dots, mut seg_skip) = (b'/', false, 0u8, 0u8);
                for (i, &b) in target.iter().enumerate().skip(1) {
                    if !(0x21..=0x7E).contains(&b) || b == b'\\' || b == b'#' {
                        return false;
                    }
                    if (b == b'/' && prev == b'/') || (b == b'.' && prev == b'.') {
                        return false;
                    }
                    prev = b;
                    if in_query {
                        continue;
                    }
                    if b == b'?' {
                        if seg_dots == 1 || seg_dots == 2 {
                            return false;
                        }
                        in_query = true;
                        continue;
                    }
                    if b == b'/' {
                        if seg_dots == 1 || seg_dots == 2 {
                            return false;
                        }
                        (seg_dots, seg_skip) = (0, 0);
                        continue;
                    }
                    if b == b'%' {
                        if let (Some(&b1), Some(&b2)) = (target.get(i + 1), target.get(i + 2)) {
                            if (b1 == b'2' && b2.eq_ignore_ascii_case(&b'f'))
                                || (b1 == b'5' && b2.eq_ignore_ascii_case(&b'c'))
                            {
                                return false;
                            }
                            if seg_skip == 0 && b1 == b'2' && b2.eq_ignore_ascii_case(&b'e') {
                                seg_dots = if seg_dots < 2 { seg_dots + 1 } else { u8::MAX };
                                seg_skip = 2;
                                continue;
                            }
                        }
                        if seg_skip == 0 {
                            seg_dots = u8::MAX;
                        } else {
                            seg_skip -= 1;
                        }
                        continue;
                    }
                    if seg_skip > 0 {
                        seg_skip -= 1;
                    } else if b == b'.' {
                        seg_dots = if seg_dots < 2 { seg_dots + 1 } else { u8::MAX };
                    } else {
                        seg_dots = u8::MAX;
                    }
                }
                in_query || (seg_dots != 1 && seg_dots != 2)
            }

            pub const REWRITE_KEYS_MAX: usize = 16;

            /// Validate a `D_REWRITE_KEY` name (`[A-Za-z][A-Za-z0-9_-]{0,63}`).
            pub fn rewrite_key_ok(key: &str) -> bool {
                let b = key.as_bytes();
                (1..=64).contains(&b.len())
                    && b[0].is_ascii_alphabetic()
                    && b
                        .iter()
                        .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
            }

            /// Emit one `D_REWRITE_KEY` describe item.
            pub fn rewrite_key(d: &mut crate::plugin::Describe<'_>, key: &str) {
                d.item(tag::D_REWRITE_KEY, key.as_bytes());
            }

            /// Emit `D_HELD_PUSH` to enable held push targets.
            pub fn held_push(d: &mut crate::plugin::Describe<'_>) {
                d.item(tag::D_HELD_PUSH, &[]);
            }

            /// Hold the lent `request` body past the call without copying (`SVC_HOLD_BODY`) when `RQ_BODY_HELD` is set.
            pub fn hold_body(
                req: &PlaneReq<'_>,
                body: crate::types::Bytes<'_>,
                out: &crate::records::Out<'_>,
            ) -> Option<crate::types::HeldBytes> {
                if req.flags & RQ_BODY_HELD == 0 {
                    return None;
                }
                crate::types::HeldBytes::hold(out.host(), body)
            }

            pub const CALLER_CARRIERS_PER_PROTOCOL: usize = 4;
            pub const WK_REF_MAX: usize = 128;

            /// Emit one `D_PROTOCOL_CALLER_CARRIER` describe item in preference order (header carrier).
            pub fn protocol_caller_carrier(
                d: &mut crate::plugin::Describe<'_>,
                word: &str,
                field: &str,
                scheme: Option<&str>,
            ) {
                protocol_caller_carrier_in(d, word, crate::auth::CF_HEADER, field, scheme);
            }

            /// Emit one `D_PROTOCOL_CALLER_CARRIER` describe item in preference order for any `CF_*` place.
            pub fn protocol_caller_carrier_in(
                d: &mut crate::plugin::Describe<'_>,
                word: &str,
                place: u32,
                field: &str,
                scheme: Option<&str>,
            ) {
                use crate::records::Writer as _;
                d.item_pod_nested(
                    tag::D_PROTOCOL_CALLER_CARRIER,
                    &crate::auth::CarrierRec { place, flags: 0 },
                    |w| {
                        w.put_text(crate::records::tag::TEXT, word)?;
                        w.put_text(crate::auth::tag::DC_FIELD, field)?;
                        match scheme {
                            Some(scheme) => w.put_text(crate::auth::tag::DC_SCHEME, scheme),
                            None => Ok(()),
                        }
                    },
                );
            }

            /// Emit one `D_ROUTE_ISSUES` describe item for `route`.
            pub fn route_issues(d: &mut crate::plugin::Describe<'_>, route: u32) {
                let mut body = [0u8; 8];
                body[..4].copy_from_slice(&route.to_le_bytes());
                d.item(tag::D_ROUTE_ISSUES, &body);
            }

            /// Opt-in flag for object-shaped upstream binding facts at `D_CALLER_UPSTREAMS_PATH`.
            pub const FB_UPSTREAM_BINDING_FACTS: u64 = 1 << 6;

            pub use crate::vocab::route1::{
                CALLERS_DISTINCT, CALLERS_SHARED, MONEY_NONE, MONEY_UNIT, ROUTE_ADMIN, ROUTE_CATALOG,
                ROUTE_LINE, ROUTE_RECOVERY, ROUTE_UPGRADE, RouteAdmissionRec, RouteFault, RouteRec,
                SCOPE_NONE, SCOPE_SELECTED, SCOPE_WALK,
            };
            /// Host-side typed proxy for a plane plugin instance.
            #[cfg(feature = "host")]
            pub struct Proxy {
                // Drop order invariant: drop `live` first so `inst` drops the final `Arc` under the close entry guard.
                live: std::sync::Arc<crate::ffi::host::Instance<Marker>>,
                inst: std::sync::Arc<crate::host_side::driver::Instance>,
            }

            #[cfg(feature = "host")]
            impl Proxy {
                /// Bind to a plane instance; returns `None` if `inst` is another kind.
                pub fn bind(inst: std::sync::Arc<crate::host_side::driver::Instance>) -> Option<Self> {
                    let live = inst.live::<Marker>()?;
                    Some(Proxy { inst, live })
                }

                pub fn instance(&self) -> &std::sync::Arc<crate::host_side::driver::Instance> {
                    &self.inst
                }

                plane_opener_pair!(request, request_deferred, M_REQUEST, (req: &PlaneReq<'_>, body: &[u8]), |self, lease| {
                    pack::request(crate::host_side::proxy::now(), req, crate::types::Bytes::new(body), |call| self.live.open_session(slot::request, call, lease))
                });
                plane_sync_pair!(render, render_deferred, M_RENDER, (req: &PlaneReq<'_>, what: u32, arg: &[u8]), |self, lease| {
                    pack::render(crate::host_side::proxy::now(), req, what, crate::types::Bytes::new(arg), |call| self.live.call(slot::render, call, lease))
                });
                plane_opener_pair!(probe, probe_deferred, M_PROBE, (target: &Target<'_>), |self, lease| {
                    pack::probe(crate::host_side::proxy::now(), target, |call| self.live.open_session(slot::probe, call, lease))
                });
                plane_sync_pair!(demux, demux_deferred, M_DEMUX, (key: &str, message: &[u8]), |self, lease| {
                    pack::demux(crate::host_side::proxy::now(), crate::types::Str::new(key), crate::types::Bytes::new(message), |call| self.live.call(slot::demux, call, lease))
                });

                pub fn admin<'a, N: crate::host_side::needs::Needs>(
                    &'a self,
                    drv: &'a mut crate::host_side::driver::Driver<'a, N>,
                    req: crate::host_side::out_bufs::HostOut,
                    op: u32,
                ) -> impl core::future::Future<
                    Output = Result<crate::host_side::answer::OwnedAnswer, crate::fail::CallError>,
                > + Send
                + 'a {
                    use crate::host_side::proxy;
                    proxy::chain::<Marker, _, _>(&self.inst, drv, proxy::entry(M_ADMIN), req, move |req, lease| {
                        let _ = req;
                        let (bufs, at) = proxy::staged(req);
                        self.live
                            .start(slot::admin, bufs, |b, cross| pack::admin(crate::host_side::proxy::now(), op, b.get(at), cross), lease)
                            .into()
                    })
                }

                pub fn select_resources<'o>(
                    &self, buf: &'o mut crate::host_side::out_bufs::HostOut,
                    mode: u32, req: &PlaneReq<'_>, body: &[u8],
                ) -> Result<crate::host_side::answer::Answer<'o>, crate::fail::CallError> {
                    use crate::types::Bytes;
                    use crate::fail::{CallError, FaultReason};
                    use crate::records::{Records, RecErr, tag};
                    if !self.inst.is_live() { return Err(CallError::Quarantined); }
                    let pure = crate::host_side::entry::Pure::enter();
                    let status=crate::host_side::driver::step(self.inst.slot,
                        crate::host_side::proxy::entry(M_SELECT_RESOURCES), None, buf, |lease| {
                            pack::select_resources(crate::host_side::proxy::now(), mode, req, Bytes::new(body), |call| {
                                self.live.call(slot::select_resources, call, lease)
                            })
                        }).ok_or(CallError::Fault(FaultReason::BadInstance))?;
                    if pure.violated() || Records::new(buf.bytes()).any(|r| r.is_ok_and(|r|r.tag==tag::TOKEN)) {
                        return Err(self.inst.charge(FaultReason::BadRecords(RecErr::Reserved)));
                    }
                    crate::host_side::answer::Answer::parse(status,buf.bytes())
                        .map_err(|r|self.inst.charge(r))
                }
            }

            /// Host-side handle for a live plane session (`Send`, `!Sync`, `!Clone`; `Drop` cancels).
            #[cfg(feature = "host")]
            pub struct SessionHandle {
                // Drop order invariant: cancel `session` before releasing `inst`.
                session: crate::ffi::host::Session<Marker>,
                inst: std::sync::Arc<crate::host_side::driver::Instance>,
            }

            #[cfg(feature = "host")]
            impl SessionHandle {
                pub fn instance(&self) -> &std::sync::Arc<crate::host_side::driver::Instance> {
                    &self.inst
                }

                pub fn channel<'o>(
                    &mut self,
                    buf: &'o mut crate::host_side::out_bufs::HostOut,
                    target: &Target<'_>,
                ) -> Result<crate::host_side::answer::Answer<'o>, crate::fail::CallError> {
                    use crate::fail::{CallError, FaultReason};
                    use crate::records::{Records, RecErr, tag};
                    if !self.inst.is_live() { return Err(CallError::Quarantined); }
                    let pure = crate::host_side::entry::Pure::enter();
                    let status = crate::host_side::driver::step(self.inst.slot,
                        crate::host_side::proxy::entry(M_CHANNEL), None, buf, |lease| {
                            pack::channel(crate::host_side::proxy::now(), target, |call| {
                                self.session.call(slot::channel, call, lease)
                            })
                        }).ok_or(CallError::Fault(FaultReason::BadInstance))?;
                    if pure.violated() || Records::new(buf.bytes()).any(|r| r.is_ok_and(|r| r.tag == tag::TOKEN)) {
                        return Err(self.inst.charge(FaultReason::BadRecords(RecErr::Reserved)));
                    }
                    crate::host_side::answer::Answer::parse(status, buf.bytes())
                        .map_err(|r| self.inst.charge(r))
                }

                plane_session_pair!(upstream, upstream_deferred, M_UPSTREAM, (target: &Target<'_>), |self, lease| {
                    pack::upstream(crate::host_side::proxy::now(), target, |call| self.session.call(slot::upstream, call, lease))
                });
                plane_session_pair!(piece, piece_deferred, M_PIECE, (from: u32, exchange: u32, flags: u32, bytes: &[u8]), |self, lease| {
                    pack::piece(crate::host_side::proxy::now(), from, exchange, flags, crate::types::Bytes::new(bytes), |call| self.session.call(slot::piece, call, lease))
                });
                plane_session_pair!(rewrite, rewrite_deferred, M_REWRITE, (conversation: &[u8]), |self, lease| {
                    pack::rewrite(crate::host_side::proxy::now(), crate::types::Bytes::new(conversation), |call| self.session.call(slot::rewrite, call, lease))
                });

                /// One piece on previously charged fixed output storage. The input is borrowed for this call;
                /// this does not select a command or establish admission/lease authority.
                pub fn piece_fixed<'o>(
                    &mut self,
                    buf: &'o mut [u8],
                    from: u32,
                    exchange: u32,
                    flags: u32,
                    bytes: &[u8],
                ) -> Result<(crate::host_side::answer::Answer<'o>, usize), crate::fail::CallError> {
                    use crate::types::Bytes;
                    crate::host_side::proxy::sync_fixed(&self.inst, crate::host_side::proxy::entry(M_PIECE), buf, |lease| {
                        pack::piece(crate::host_side::proxy::now(), from, exchange, flags, Bytes::new(bytes), |call| {
                            self.session.call(slot::piece, call, lease)
                        })
                    })
                }

                /// Consume and finalize the session; `Drop` has nothing left to cancel.
                pub fn end<'o>(self, buf: &'o mut crate::host_side::out_bufs::HostOut) -> Result<crate::host_side::answer::Answer<'o>, crate::fail::CallError> {
                    let SessionHandle { inst, session } = self;
                    crate::host_side::proxy::sync(&inst, crate::host_side::proxy::entry(M_END), buf, |lease| {
                        pack::end(crate::host_side::proxy::now(), |call| session.end(slot::end, call, lease))
                    })
                }

                pub fn end_deferred<'o>(self, buf: &'o mut crate::host_side::out_bufs::HostOut) -> Result<crate::host_side::answer::DeferredAnswer<'o>, crate::fail::CallError> {
                    let SessionHandle { inst, session } = self;
                    crate::host_side::proxy::sync_deferred(&inst, crate::host_side::proxy::entry(M_END), buf, |lease| {
                        pack::end(crate::host_side::proxy::now(), |call| session.end(slot::end, call, lease))
                    })
                }

                /// Consumes the handle without calling `end` or `cancel`, after the plugin already
                /// retired the session slot inside `request` or `piece` via `FINISH_CLOSED`.
                pub fn retire(mut self) {
                    self.session.retire();
                }

                /// Marks the handle retired in place so a subsequent `Drop` skips `cancel`.
                pub fn mark_retired(&mut self) {
                    self.session.retire();
                }
            }
        }
    }
}

impl crate::call::Parts for plane::PlaneReq<'_> {
    const PARTS: &'static [crate::call::Part] = Self::FIELD_PARTS;
}

impl crate::call::Parts for plane::Target<'_> {
    const PARTS: &'static [crate::call::Part] = Self::FIELD_PARTS;
}

#[cfg(test)]
mod origin_path_tests {
    use super::plane::origin_path_ok;

    fn reference_origin_path_ok(target: &[u8]) -> bool {
        fn dot_segment(segment: &[u8]) -> bool {
            let (mut rest, mut dots) = (segment, 0usize);
            while let Some(&first) = rest.first() {
                if first == b'.' {
                    rest = &rest[1..];
                } else if rest.len() >= 3
                    && first == b'%'
                    && rest[1] == b'2'
                    && rest[2].eq_ignore_ascii_case(&b'e')
                {
                    rest = &rest[3..];
                } else {
                    return false;
                }
                dots += 1;
            }
            dots == 1 || dots == 2
        }
        if target.first() != Some(&b'/')
            || !target
                .iter()
                .all(|&b| (0x21..=0x7E).contains(&b) && b != b'\\' && b != b'#')
            || target.windows(2).any(|w| w == b"//" || w == b"..")
        {
            return false;
        }
        let path = target
            .iter()
            .position(|&b| b == b'?')
            .map_or(target, |q| &target[..q]);
        let encoded_separator = path.windows(3).any(|w| {
            w[0] == b'%'
                && ((w[1] == b'2' && w[2].eq_ignore_ascii_case(&b'f'))
                    || (w[1] == b'5' && w[2].eq_ignore_ascii_case(&b'c')))
        });
        !encoded_separator && !path.split(|&b| b == b'/').any(dot_segment)
    }

    #[test]
    fn one_pass_origin_path_ok_matches_reference() {
        let cases = [
            "",
            "relative/path",
            "/",
            "//evil.example/a",
            "/a//b",
            "/v1/chat/completions",
            "/v1/chat?a=1&b=..&c=%2e%2e",
            "/v1/chat?a=1&b=%2e%2e&c=%2f",
            "/v1/../secret",
            "/v1/..",
            "/v1/.",
            "/v1/./a",
            "/../a",
            "/v1/..a",
            "/v1/a..",
            "/v1/a..b",
            "/v1/%2e/x",
            "/v1/%2E/x",
            "/v1/%2e%2e/x",
            "/v1/.%2e/x",
            "/v1/%2e%2e%2e/x",
            "/v1/%2ex/x",
            "/v1/a%2e/x",
            "/v1/%2f/x",
            "/v1/%2F/x",
            "/v1/%5c/x",
            "/v1/%5C/x",
            "/v1/%20ok",
            "/v1/%2",
            "/v1/a\\b",
            "/v1/a#frag",
            "/v1/a b",
            "/v1/a\x7fb",
            "/v1/a\x00b",
            "/v1/ok?k=v#frag",
            "/v1/ok?k=v\\w",
        ];
        for c in cases {
            assert_eq!(
                origin_path_ok(c.as_bytes()),
                reference_origin_path_ok(c.as_bytes()),
                "mismatch on {c:?}"
            );
        }
    }
}
