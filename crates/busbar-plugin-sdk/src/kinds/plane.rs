// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The plane kind: the `Plane` trait and the `plane` module (IF §8, §10.4), one `kind!` block (W1-A4b).

crate::kind! {
    /// A plane maps one protocol (each plane its own wire protocols). It reports facts, usage, wants
    /// and intents. It never routes, retries, prices, authenticates, holds credentials or keys, delivers pushes,
    /// owns sockets or keeps state across replicas: core does. Per-request protocol state lives in `Session`
    /// (owned by the shim slots, §6.5); cross-request state lives in core records via LOOKUP/STORE/DELETE.
    /// Every intent names a protocol, a grant, a configured upstream name or a key, never a plugin (236).
    pub trait Plane: kind = 6, abi = 1, session {
        views {
        /// One client request. route = the D_ROUTE id core matched. auth = the CALLER_* class of the route
        /// that admitted **this request** (CALLER_HOLDER, CALLER_ANYONE or CALLER_SIGNED; 1.6.0: the route
        /// mask is retired). identity = generic ID_* records (the auth answer's identity prefix, or the claims
        /// of a core-issued credential), empty for CALLER_ANYONE without credentials. ticket_record = the
        /// bytes the plane stored with the core-issued credential that admitted this request (IR_RECORD at
        /// I_ISSUE_FOR_RESOURCE), non-empty only when such a credential carried one: a caller who presented a
        /// core-issued credential is known by a non-empty ticket_record. An ISSUE_ONCE credential is consumed
        /// at admission, so its record reaches exactly one request.
        /// Round 10: carrier = the core-minted id of the line-carrier session this request is one line of
        /// (§12.23): non-zero exactly on a ROUTE_LINE route, the same value for every line of one carrier,
        /// never reused in the process; 0 elsewhere. work = the durable-work reference core is recovering
        /// (§12.24): non-empty exactly when flags has RQ_RECOVERY (the text a WORK_OPEN answered).
        /// Pure `select_resources` is pre-authentication: auth is 0, identity/ticket_record are empty,
        /// carrier is 0 and work is empty. The request bytes and host-selected route remain exact.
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
        /// One upstream attempt (or probe target) core chose. the protocol word and member name come from core config; params
        /// are that route's configured parameters; upstream = the configured upstream (member) name, operator
        /// vocabulary (an upstream server, a peer, a provider entry), never a plugin. flags = TGT_*.
        /// URL, TLS pin and client identity of that upstream are core config and never reach the plane.
        /// Round 13: provider = the plane-owned keys of that upstream's `providers:` entry, exactly as core
        /// validated them against this plane's D_PROVIDER_SCHEMA at config load: one UTF-8 JSON object
        /// (canonical, the same bytes on every attempt to that member; `{}` when the entry has none).
        /// Round 14: only the keys **this plane's** schema names (its projection of the resolved entry, never
        /// `protocol`, never a key only another plane declares; §8.6 provider keys). Nested
        /// lists and tables (error_map and the like) travel inside it; the plane parses it with its own
        /// JSON parser (AGREED 223) and may cache the parse per `upstream`.
        pub struct Target<'a> {
            pub attempt: u32,
            pub flags: u32,
            pub protocol: crate::types::Str<'a>,
            pub member: crate::types::Str<'a>,
            pub base_path: crate::types::Str<'a>,
            pub upstream: crate::types::Str<'a>,
            pub provider: crate::types::Str<'a>,
            // The `path` parameter is the raw UTF-8 full static request-path override, including
            // its configured query. The plane applies it before wire encoding, query precedence
            // and signing. `base_path` remains the separate configured path_base.
            pub params: crate::types::Slice<'a, crate::types::Pair<'a>>,
            // Host-prepared admission records; an empty block conveys no resource authority.
            pub admission: crate::types::Bytes<'a>,
        }
        }
        pods {
        /// Credential intent: flags is need::credential::MINT or REVOKE. Tail is arg0 of that operation.
        pub struct CredentialRec {
            pub check: u32,
            pub flags: u32,
        }
        /// CREDENTIAL_ANS: need_status, expiry, and (only on successful mint) a nested PAIR of id and signed token.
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
        /// Plane 2.0: the D_ROUTE body (`RouteRec`: route, methods, flags, auth; tail = the path pattern)
        /// and the D_ROUTE_ADMISSION body (`RouteAdmissionRec`) are the shared route vocabulary,
        /// `vocab::route1`, re-exported here with the ROUTE_*, SCOPE_*, MONEY_* and CALLERS_* words. A route
        /// is one D_ROUTE and exactly one D_ROUTE_ADMISSION, every field stated, no default: a route without
        /// its admission item cannot be mounted (DescribeInvalid, naming the route). 1.6.0: `auth` is always
        /// 0 (a nonzero value is DescribeInvalid); the route's callers are its D_ROUTE_CALLER class, required
        /// once per route, and core derives its own admission from that class.
        /// D_ROUTE_RESOURCES head: the D_ROUTE id the item applies to (`_r` = 0).
        pub struct RouteHeaderRec {
            pub route: u32,
            pub _r: u32,
        }
        /// Carrier and credential intent for an upstream exchange (CARRIER_*, OUTBOUND_DEFAULT | OUTBOUND_NONE;
        /// round 22: the plane never states the credential mode, core derives it, §12.18). Optional first
        /// record of the `upstream` answer (exchange 0); absent = CARRIER_DEFAULT, OUTBOUND_DEFAULT.
        pub struct UpCarrier {
            pub carrier: u32,
            pub outbound: u32,
        }
        /// Starts upstream exchange `exchange` (≥ 1, chosen by the plane, unique per session) on the session's
        /// current target (round 18: set by FORWARD, in `request` or deferred in `piece`; none yet = FAULT), over `carrier` with credential mode `outbound`. Followed by H_METHOD, H_PATH,
        /// UP_SCOPE?, PAIR*, UP_BODY*/UP_MSG*, UP_END?. CARRIER_DATAGRAM (round 27): no H_METHOD/H_PATH/body; PAIR* =
        /// the opening, either exactly one `mirror` = the decimal number of this session's RV_ACCEPT client
        /// exchange (core offers that caller leg's lines mirrored, once they have settled), or ≥ 1 lines
        /// `media` = <kind> then `channel` = <label>, in offer order; anything else is FAULT. Core dials a
        /// datagram session with that opening and answers P_RENDEZVOUS with the local offer (§12.13).
        pub struct UpNew {
            pub exchange: u32,
            pub carrier: u32,
            pub outbound: u32,
            pub _r: u32,
        }
        /// Tail = one message (or fragment) of a duplex session. flags = MSG_*.
        pub struct MsgRec {
            pub flags: u32,
            pub _r: u32,
        }
        /// A message on any exchange (client side 0, an upstream exchange, or a rendezvous exchange), on
        /// `stream` (0 for single-stream carriers; media/data-channel id for rendezvous). Tail = payload.
        /// 1.6 growth (media sessions): on a media stream of a rendezvous exchange of a D_ROUTE_MEDIA route (one
        /// whose STREAM_KIND said SK_MEDIA) flags may hold MSG_FLUSH (alone, tail empty) or MSG_PACED (with
        /// MSG_TEXT or MSG_BINARY, never MSG_ASK); either anywhere else is FAULT BadRecords. An empty tail
        /// without MSG_FLUSH is no message and stays refused.
        pub struct ExMsg {
            pub exchange: u32,
            pub flags: u32,
            pub stream: u64,
        }
        /// 1.6 growth (media sessions), core-written: what one stream of a rendezvous exchange is, stated once
        /// per stream, only on a route that states D_ROUTE_MEDIA. Before the stream's first message core
        /// delivers exactly one P_HEAD piece for it whose bytes are the stream's U64Rec, then one STREAM_KIND
        /// record, then the transport's own head pairs (PAIR*) unchanged. kind = SK_MEDIA or SK_CHANNEL; line =
        /// the stream's index in the opening's order (media and channels counted together, from 0); tail = the
        /// opening's own word for it (the media kind for SK_MEDIA, the channel label for SK_CHANNEL). A message
        /// on a stream with no such head is never delivered. A plane routes by this record alone.
        pub struct StreamKindRec {
            pub kind: u32,
            pub line: u32,
        }
        /// Tail = key. LK_PREFIX: list up to `limit` keys with that prefix. LK_CALLER: key is scoped to the
        /// request's verified subject (core adds the scope; the plane never sees it). Round 12, LK_CHAIN (not
        /// with LK_PREFIX): read the host chain named by the key; the tail is the chain key followed by 8 bytes,
        /// `after` (u64 LE, 0 = from the first entry). Answer: up to `limit` LOOKUP_HITs, entries in append
        /// order after `after`, each with key = chain key ‖ seq (u64 BE) and value = the entry exactly as
        /// appended, every one verified by core before it is handed over; then exactly one CHAIN_STATE.
        pub struct LookupRec {
            pub flags: u32,
            pub limit: u32,
        }
        /// Round 12, core-built, after the hits of one LK_CHAIN LOOKUP. len = entries the chain holds;
        /// broken_at = 0 when every entry up to `len` verified, else the first seq that failed verification or
        /// is missing (a missing tail entry included); hits stop before it.
        pub struct ChainState {
            pub lookup: u32,
            pub _r: u32,
            pub len: u64,
            pub broken_at: u64,
        }
        /// Core-built, one per hit. `lookup` = 0-based index of the LOOKUP in the answer. Tail = key then value.
        pub struct LookupHit {
            pub lookup: u32,
            pub key_len: u32,
        }
        /// Tail = key (key_len) then value. flags = LK_CALLER? | LK_CHAIN?. ttl_s 0 = no expiry (round 12; a
        /// non-zero value is clamped to core's records maximum, §12.5): a plane keeps an active task with 0
        /// and re-stores it with a TTL once terminal. Round 12, LK_CHAIN: append `value` (≤ 64 KiB) as the
        /// next entry of the host chain named by `key`; core assigns the sequence (1, 2, ...), frames it
        /// length-prefixed, links it into the chain's hash under the instance's namespace and scope, and
        /// seals it, exactly as kernel host_chains.rs does today; ttl_s must be 0 (else P_STORE_FAILED). Not
        /// allowed inside COMMIT. A DELETE of a key drops its plain record and its chain. 1.6 growth, LK_RETAIN
        /// (never with LK_CHAIN): the record is one of the instance's retained records (a finished one); core
        /// keeps at most the plane's D_RETAIN_MAX of them across every caller scope, and a retained STORE past
        /// the bound deletes the oldest-written one's plain record in the same commit. A plane that states no
        /// D_RETAIN_MAX gets P_STORE_FAILED for it.
        pub struct StoreRec {
            pub flags: u32,
            pub key_len: u32,
            pub ttl_s: u64,
        }
        /// Tail = nested: H_METHOD, PUSH_URL, PUSH_TRUST?, PUSH_REF?, PAIR*, BODY. Core delivers it (egress, retry,
        /// backoff, durable queue) until `ttl_s` passes, audits its outcome, and hands the outcome back with
        /// admin(ADMIN_PUSH_OUTCOME) when the push stated PUSH_REF.
        pub struct PushRec {
            pub ttl_s: u64,
        }
        /// DATA-PUSH-HELD-TARGET: a held push target, set or deleted by a verified caller's session (never the
        /// anonymous caller's). flags 0 = SET: tail = nested H_METHOD, PUSH_URL, PUSH_TRUST?, PUSH_REF (the task
        /// the target is for, 1..=128 bytes), PAIR* (the headers every delivery presents, the caller's credential
        /// among them). Core judges the address (`https` only, no userinfo, the destination guard as JUDGE runs
        /// it), seals the headers and the address's query under a key bound to (instance, reference), binds the
        /// target to the verified subject, the instance and the task, and answers one PUSH_TARGET record
        /// (PushAns + TEXT: the target's reference, 32 lower-case hex digits, 128 bits from core's generator, never
        /// derived from the task or the address) in the P_PUSH piece. A second SET for the same task replaces the
        /// first, whose reference is then dead. `ttl_s` is mandatory (0 is refused) and clamped to core's ceiling.
        /// PT_DELETE: tail = PUSH_REF alone; the task's target is removed. The plane never gets the address, the
        /// headers or the credential back.
        pub struct PushTargetRec {
            pub check: u32,
            pub flags: u32,
            pub ttl_s: u64,
        }
        /// Core-built, in the P_PUSH piece, in intent order: one PUSH_TARGET record (PushAns + TEXT reference) per
        /// PUSH_TARGET, and one PUSH record (PushAns, check 0, no tail) for a held PUSH. status 0 = done, else a
        /// generic REFUSED code (R_NOT_FOUND for a reference this node does not hold: retryable, it may not have
        /// learned it yet). The tail is empty unless a SET was done.
        pub struct PushAns {
            pub check: u32,
            pub status: u32,
        }
        pub struct WakeAt {
            pub mono_ns: u64,
        }
        /// A core decision for the client: status core chose (clamped 400..=599), code = a generic R_*/F_*
        /// (< 0x100; never another kind's code, §12.15), tail = core-written UTF-8 text (≤ 300 bytes).
        pub struct RefusalRec {
            pub status: u32,
            pub code: u32,
        }
        /// The outcome of one upstream attempt, stated as a fact for core to decide on (185). verdict =
        /// ATT_*; class = FC_* (from the protocol body and the operator's `error_map`, not only the status);
        /// retry_after_s = what the upstream asked (body or header), 0 = none. Tail = operator-only reason text
        /// (scrubbed, audited, never shown to a client). Answer of `upstream` (ATT_DECLINE only) or of the
        /// `piece(FROM_UPSTREAM, P_HEAD | P_BODY | P_END)` that let the plane classify the attempt.
        pub struct AttemptRec {
            pub verdict: u32,
            pub class: u32,
            pub retry_after_s: u64,
        }
        /// One compliance row for core's audit chain, written under the request's verified principal by core.
        /// verdict = AUDIT_*. Tail = action (action_len bytes, `[a-z0-9_.:]{1,64}`, e.g. `member.call`,
        /// `resource.read`), then resource text (≤ 256 bytes, scrubbed).
        pub struct AuditRec {
            pub verdict: u32,
            pub action_len: u32,
        }
        /// "Does the caller hold this grant?" Tail = grant name text (operator vocabulary, e.g.
        /// `alpha:search`, `beta:live`). `check` = plane-chosen id echoed in ENTITLE_ANS.
        pub struct EntitleRec {
            pub check: u32,
            pub _r: u32,
        }
        /// Core-built answer to one ENTITLE: granted = 1 or 0.
        pub struct EntitleAns {
            pub check: u32,
            pub granted: u32,
        }
        /// A far-end session description. RV_ACCEPT: a client brought this offer; core creates a media session
        /// accepting it as client exchange `exchange`. RV_REMOTE: the far end's answer for upstream exchange
        /// `exchange` opened with CARRIER_DATAGRAM. Tail = session description text.
        /// Answer first (MEDIA-ANSWER-FIRST): an RV_ACCEPT in a `request` or `piece(FROM_CORE)` answer of a session
        /// that has not forwarded may be followed, in the same answer, by the W_* wants (FACT/FACT_TEXT) of the walk
        /// the session will forward after its answer (W_MEMBER: the member). Core admits that walk with the request,
        /// once: the key's grant and the money are judged on that member, an issued credential's member must be it,
        /// and the deferred FORWARD must restate the same walk (else refused). An accept stating no W_MEMBER admits
        /// the route's unnamed walk; a member named only later is a second admission and is refused. A want before
        /// the accept, after an RV_REMOTE, or in any other answer with no FORWARD = FAULT. The walk is stated ONCE:
        /// beside the one RV_ACCEPT of its answer, the session's first accept, before the unit is admitted and before
        /// any FORWARD, each W_* key at most once (W_NEEDS may repeat). A second W_MEMBER (another member or the same),
        /// wants beside two accepts, an accept after the wants, the wants of a later accept, and wants stated after
        /// the admission or after a FORWARD = FAULT (never resolved to the first or the last). Beside the accept stand
        /// only the wants core reads, in their shape: W_MEMBER, W_UPSTREAM, W_STICKY as FACT_TEXT, W_STREAM, W_SIGHT
        /// as FACT, W_NEEDS as for a FORWARD; at most 16 W_NEEDS, so at most 21 wants.
        /// Any other W_* key, another shape or a 17th need = FAULT. No new tag.
        pub struct RendezvousRec {
            pub exchange: u32,
            pub flags: u32,
        }
        /// The session outlives its client response: core keeps driving its upstream exchanges, WAKE_AT and
        /// FROM_CORE pieces until FINISH or `ttl_s` (clamped) passes, then calls `end`. Tail = signal key
        /// (may be empty): a SIGNAL with that key from any session of this instance **in this process**
        /// reaches this one (round 20: never another replica's; state other replicas must see goes through
        /// records, COMMIT with REC_PRED, read back by LOOKUP on WAKE_AT).
        /// Round 18: keys are not unique; a SIGNAL or a DX_BROADCAST demux (§12.19) reaches every session
        /// registered under the key. A session whose client response is still open (a listen stream) may
        /// DETACH to register its key; its client side stays open until it ends it or the client goes.
        pub struct DetachRec {
            pub ttl_s: u64,
            pub flags: u32,
            pub _r: u32,
        }
        /// Deliver `piece(FROM_CORE, 0, P_SIGNAL, tail)` to every detached session of this instance registered
        /// under the key (round 18: every, not one; today's keys are unique per task, so nothing changes for them) (flags LK_CALLER: only within the same verified subject). Tail = key. No such session:
        /// dropped silently (the plane learns nothing about other sessions). **Round 20: instance-local, this
        /// process only.** A SIGNAL never crosses replicas and is best-effort (a full session channel drops
        /// it), so it may only shorten a wait; anything a verb on another replica must change (a
        /// task cancel or task update) is a COMMIT on the record the session polls (§8.6 mapping row).
        pub struct SignalRec {
            pub flags: u32,
            pub _r: u32,
        }
        /// "Commit these record changes atomically" (§12.5). Tail = nested generic REC_PRED*, REC_PUT*,
        /// REC_DEL* (REC_CALLER = the request subject's scope). Answered by COMMITTED (P_COMMITTED).
        pub struct CommitRec {
            pub check: u32,
            pub _r: u32,
        }
        /// Core-built. outcome = commit::APPLIED | CONFLICT (then `failed` = index of the first failed
        /// predicate) | 0 with `status` = a REFUSED code (quota, size, store unavailable). Nothing applied unless APPLIED.
        pub struct CommittedRec {
            pub check: u32,
            pub outcome: u32,
            pub failed: u32,
            pub status: u32,
        }
        /// "I observed this counterparty offering these items" (§12.14). Tail = nested TR_PARTY (text: a
        /// configured upstream name), TR_CATALOG? (32 bytes: SHA-256 of the whole listing), TR_ITEM* (pair
        /// shape: item name → 32-byte SHA-256 digest the plane computed from what the upstream sent).
        /// No answer: the trust book records it (a sighting that drifts from the approval quarantines).
        pub struct SightRec {
            pub flags: u32,
            pub _r: u32,
        }
        /// "Does the trust book let this serve?" op = TRUST_SERVES (tail: TR_PARTY, TR_ITEM? pair name →
        /// digest, empty digest = its last sighting) or TRUST_STATE (tail: TR_PARTY). **Round 7**: op =
        /// TRUST_VERIFY (tail: TR_PARTY, TR_PAYLOAD (exactly the bytes signed, before encoding), TR_SIGNATURES
        /// (the document's signatures as written: a JSON array of `{protected, signature}` objects; empty =
        /// none)): "check these detached signatures against the root core holds for this counterparty"
        /// (today's `trust.verify`, busbar-contract abi/host/service.rs:832-848). The plane never sees the root
        /// key, never chooses the algorithm (the root's key selects it) and never decides authenticity.
        /// Answered by TRUST_ANS.
        pub struct TrustRec {
            pub check: u32,
            pub op: u32,
        }
        /// Core-built. verdict = DISTRUST_* (TRUST_SERVES/TRUST_STATE) or SIGNED_* (TRUST_VERIFY).
        /// TRUST_STATE: tail = nested TR_ITEM_STATE*. TRUST_VERIFY with SIGNED_ALGORITHM or SIGNED_CRITICAL:
        /// tail = the algorithm or critical member the signature named (UTF-8, ≤ 128 bytes, core-cut; today's
        /// `into` bytes), so the plane can render it in its protocol; empty otherwise.
        pub struct TrustAns {
            pub check: u32,
            pub verdict: u32,
        }
        /// One item of a TRUST_STATE answer. flags = TS_APPROVED | TS_SIGHTED. Tail = name (name_len), then
        /// the approved digest (32, if TS_APPROVED), then the last sighted digest (32, if TS_SIGHTED).
        pub struct TrustItemState {
            pub verdict: u32,
            pub flags: u32,
            pub name_len: u32,
            pub _r: u32,
        }
        /// Attach this session's `exchange` to the core-owned long-lived channel for the current target's
        /// upstream and tail key (text, ≤ 128 bytes). carrier = CARRIER_STDIO (one child per upstream and
        /// key) or CARRIER_DEFAULT (one held request, its head records follow: H_METHOD, H_PATH, PAIR*);
        /// framing = CH_FRAME_*; flags = CH_PER_CALLER (one channel per verified subject) | CH_SERIAL (core
        /// releases one session's message only after the previous one's reply was demuxed; round 18, exactly:
        /// core writes one MSG_ASK at a time, the next only after the DEMUX with DX_FINAL for the previous one;
        /// an EX_MSG without MSG_ASK, a reply or a notification, is written at once and never waits). Answered by a
        /// piece(FROM_CORE, exchange, P_CHANNEL, CH_ATTACH). Messages to the channel are EX_MSG on `exchange`;
        /// messages from it arrive as piece(FROM_UPSTREAM, exchange, P_TEXT|P_FIN, message).
        pub struct ChanRec {
            pub exchange: u32,
            pub carrier: u32,
            pub flags: u32,
            pub framing: u32,
        }
        /// Core-built (P_CHANNEL). generation = the channel's incarnation (a restarted child is a new one);
        /// slot = this attachment's correlation number, unique within the generation (the plane puts it in
        /// its wire ids, e.g. JSON-RPC `"<slot>.<n>"`, and `demux` reads it back); greet = 1: this session
        /// must run the protocol greeting (a session-initialize handshake) and answer CH_READY before any other session's
        /// message is released; until then every inbound message goes to this session. Tail = the greeting
        /// session's CH_READY tail (greet = 0), e.g. the legacy SSE `endpoint` or server capabilities.
        pub struct ChanAttach {
            pub generation: u64,
            pub slot: u64,
            pub greet: u32,
            pub _r: u32,
        }
        /// `demux` answer (at most one per message): where core delivers this inbound channel message.
        /// flags = DX_RESIGHT (the counterparty announced a change; core schedules a sighting probe), with any
        /// route below. slot ≠ 0: to the attachment holding `slot` in the current generation, as
        /// piece(FROM_UPSTREAM, exchange, P_TEXT|P_FIN, message); with DX_FINAL (round 18) it is the reply that
        /// completes that attachment's oldest open MSG_ASK (the CH_SERIAL release point). Round 18, slot = 0 with:
        /// - DX_OUTSTANDING: a message the counterparty sent unbidden that belongs to "the call now asking"
        ///   (a stdio member's own request to the caller, such as sampling or elicitation: its id is the server's, so it carries
        ///   no slot). Core delivers it, never as a reply, to the attachment **first in the channel's ask line**:
        ///   the oldest attachment of the current generation with an MSG_ASK not yet completed by DX_FINAL (under
        ///   CH_SERIAL, the one released ask; today's `first_in_line`). Tail (optional, ≤ 4,096 bytes) =
        ///   the fallback core writes to the channel, framed per CH_FRAME_*, when the line is empty (the plane's
        ///   own protocol refusal, e.g. a JSON-RPC error under the server's id); empty tail = dropped and counted.
        /// - DX_BROADCAST: a message for every listener (a resource-updated notification). Tail = key
        ///   (1..=128 bytes, the plane's choice). Core delivers piece(FROM_CORE, 0, P_SIGNAL | P_TEXT, message) to
        ///   every session of this plane instance registered under the key by DETACH (on a CH_PER_CALLER channel,
        ///   only sessions of the channel's subject), at most MAX_FANOUT, each on its bounded session channel (a
        ///   full one drops for that session and counts); the plane learns nothing about the others.
        /// - neither: dropped (audited at debug), as before.
        /// slot ≠ 0 with DX_OUTSTANDING or DX_BROADCAST, both of those together, DX_FINAL without a slot, a tail on
        /// a slot answer, a DX_BROADCAST key outside 1..=128 bytes or a fallback over 4,096 bytes = FAULT.
        pub struct DemuxRec {
            pub slot: u64,
            pub flags: u32,
            pub _r: u32,
        }
        /// 1.6 growth, the bytes of `piece(FROM_CORE, 0, P_ENDING)`: reason = END_*.
        pub struct EndingRec {
            pub reason: u32,
            pub _r: u32,
            /// Remaining drain window in milliseconds, measured when core sends the notice.
            /// Zero for other reasons or when no window remains. Readers accept the older
            /// eight-byte prefix as zero; the reason and reserved word retain their offsets.
            pub drain_remaining_ms: u64,
        }
        /// 1.6 growth, the bytes of `piece(FROM_CORE, 0, P_LOW_BALANCE)`: the budget limit's amount and
        /// what remains of it, in micros, and the limit's warn threshold in percent (1..=100).
        pub struct LowBalanceRec {
            pub limit_micros: u64,
            pub remaining_micros: u64,
            pub warn_at_percent: u32,
            pub _r: u32,
        }
        /// Round 10, "write this on line carrier `carrier`" (§12.23), outside any response. Tail = bytes (one
        /// or more `\n`-separated lines, no trailing terminator needed). Core writes the tail and one `\n` to
        /// that carrier, in answer order and, in a request answer, before that request's own response line.
        /// Core never releases an EMIT or to-client byte of an answer before that same answer's
        /// STORE/DELETE/COMMIT are applied (visible to the next LOOKUP); a failed write means its EMITs
        /// never leave.
        /// A carrier that has ended or that another instance owns drops it (`plane_emit_dropped_total`); the
        /// plane learns that a carrier ended only from admin(ADMIN_CARRIER_END).
        pub struct EmitRec {
            pub carrier: u64,
        }
        /// Round 10, durable paid work (§12.24). op = WORK_OPEN (tail: nested WK_TARGET, the path + query of
        /// the poll core will deliver; it must match one of this plane's ROUTE_RECOVERY routes, then WK_LIFETIME:
        /// U32Rec, the run's lifetime in whole seconds, 1..=RUN_LIFETIME_MAX_S, required: a provider fact the plane
        /// knows) | WORK_FIND (tail: WK_REF) | WORK_SETTLE (tail: WK_REF). A run
        /// whose final usage the plane states with RUN_USAGE is settled by core when its run receipt commits; the
        /// plane writes no settle of its own for it (WORK_SETTLE stays for work that states no run usage). A
        /// WORK_OPEN whose lifetime is missing, 0 or past RUN_LIFETIME_MAX_S has ONE outcome: the answer is FAULT
        /// BadRecords, refused whole, nothing in it takes effect; that same refusal is what the operator log names
        /// BUSBAR-7116 (`plane-run-lifetime-invalid`), never a plane-visible code. Core binds the row to the
        /// request's verified principal
        /// (the verified principal's identity, or the restored principal of an RQ_RECOVERY request); possession of a
        /// reference grants nothing to another principal. Answered by WORK_ANS (P_WORK), after the store commit.
        pub struct WorkRec {
            pub check: u32,
            pub op: u32,
        }
        /// Core-built. status 0 = done, else a generic REFUSED code (R_UNSUPPORTED: core cannot recover here,
        /// no store or no recovery runtime, §12.24; R_DENIED: no verified principal, or a reference this principal does not own;
        /// R_INVALID: a target on no recovery route; R_NOT_FOUND: an unknown reference; R_RATE_LIMITED: the
        /// instance's live-work cap). state = WORK_LIVE |
        /// WORK_SETTLED (0 when refused). Tail = nested WK_REF (OPEN, FIND), then WK_TARGET (FIND).
        pub struct WorkAns {
            pub check: u32,
            pub status: u32,
            pub state: u32,
            pub _r: u32,
        }
        /// Round 16, "judge this destination for me" (185, I3): one general intent for any destination text a
        /// plane meets in content it does not dial itself (a call argument naming a URL or host, a
        /// push-callback URL a client sets, any later case): never a protocol-specific shape. Tail = the
        /// destination as the content names it (an absolute URL, or `host[:port]`; UTF-8, ≤ 2,048 bytes, else
        /// the answer is DEST_NO_HOST). class = the `egress::*` class whose rules apply (today's `egress_class`,
        /// same five numbers; > 4 is FAULT BadRecords). flags = JUDGE_RESOLVE? | JUDGE_REFUSE_PRIVATE? (today's
        /// DEST_RESOLVE and DEST_REFUSE_PRIVATE, same bits; any other bit is FAULT BadRecords). Core runs its
        /// one destination guard on it (§12.1: connector `GuardJudge`, the operator's `Destinations` and
        /// `advanced.allow_destinations`, the metadata and obfuscation checks; with JUDGE_RESOLVE also the DNS
        /// resolution and every answered address, the node's own ports included), dials nothing, and answers
        /// JUDGE_ANS (P_JUDGED). Allowed in `request` and `piece` answers only (BadRecords elsewhere).
        pub struct JudgeRec {
            pub check: u32,
            pub class: u32,
            pub flags: u32,
            pub _r: u32,
        }
        /// Core-built. verdict = DEST_* (today's `dest.judge` verdicts, same numbers). No tail: the plane never
        /// learns a resolved address, the matched rule or another destination's state; it renders the verdict
        /// in its own protocol (a call error, a push-config refusal in the client's error text).
        pub struct JudgeAns {
            pub check: u32,
            pub verdict: u32,
        }
        /// 1.6 growth, D_ROUTE_CALLER: the D_ROUTE id and its caller class (CALLER_*).
        pub struct RouteCallerRec {
            pub route: u32,
            pub class: u32,
        }
        /// 1.6 growth (media sessions), D_ROUTE_MEDIA: the D_ROUTE id that opens media sessions, the most
        /// RV_ACCEPT one session on it may state (`accepts`, 1..=1), and MS_* flags. `_r` = 0.
        pub struct RouteMediaRec {
            pub route: u32,
            pub accepts: u32,
            pub flags: u32,
            pub _r: u32,
        }
        /// 1.6 growth, HS_ROUTE (nested in D_HEAD_SPAN): a declared route the head rule is read on, and
        /// `own` = 1 when the rule's decision there is the route's own D_ROUTE_SPAN (0: the rule's HS_SPAN).
        pub struct HeadRouteRec {
            pub route: u32,
            pub own: u32,
        }
        /// 1.6 growth, D_FACT_KEY head: the fact key (FACT_KEY_FIRST..=FACT_KEY_LAST) and FK_* flags.
        pub struct KeyDeclRec {
            pub key: u32,
            pub flags: u32,
        }
        /// 1.6 growth, I_ISSUE_FOR_RESOURCE head. flags = ISSUE_ONCE?; ttl_s is clamped by core.
        pub struct IssueRec {
            pub check: u32,
            pub flags: u32,
            pub ttl_s: u64,
        }
        /// 1.6 growth, core-built I_ISSUED head. status 0 = issued (tail = the credential text, opaque to the
        /// plane), else a generic REFUSED code.
        pub struct IssuedRec {
            pub check: u32,
            pub status: u32,
            pub expires_at_s: u64,
        }
        /// "How is this member set doing now?" for the plane's admin views (beside TRUST_STATE). Tail = the set
        /// name (UTF-8, 1..=128 bytes), a member set of this instance's own block. Allowed in `request` and `piece`
        /// answers only (BadRecords elsewhere); a DATA unit's answer may not state it. Answered by
        /// the core-built answer below (MemberSetAns, P_SET), in intent order.
        pub struct MemberSetRec {
            pub check: u32,
            pub _r: u32,
        }
        /// Core-built, read from core's lane state at one clock reading. status 0 = answered, else a generic
        /// REFUSED code (R_NOT_FOUND: no such member set; R_DENIED: not an operator's admin session; R_UNSUPPORTED:
        /// core cannot read the set's health here), every count 0 when refused. usable = 1 when any member can take
        /// a call now, else 0; inflight = the calls now running on its members (sum); trip_count = its members'
        /// breaker trips (sum). No tail: the plane never learns a member's own state.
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
            /// to client: RESPOND (head; followed by PAIR* headers), BODY* (byte stream) or MSG* (framed), END.
            RESPOND = 0x0100;
            BODY = 0x0101;
            END = 0x0102;
            /// Round 8, to client: TRAILERS (empty body), then PAIR* trailer fields, then END. At most one per
            /// response, after RESPOND (and any BODY*/MSG*) and immediately before END. Generic pairs: a plane whose status rides in
            /// trailers sends its status pairs here (today's EMIT_FINAL_STATUS),
            /// including a non-OK status after messages were sent. Core hands them to the client transport as
            /// `emit(E_TRAILERS, PAIR*)` (§8.7, §11.3); with no BODY*/MSG* before it on an HTTP/2 carrier, core
            /// sends head + trailers as one HEADERS frame with END_STREAM (trailers-only).
            TRAILERS = 0x0148;
            /// intent: FORWARD, then wants as FACT/FACT_TEXT (W_*).
            FORWARD = 0x0103;
            /// upstream exchange 0 (answer to `upstream`/`probe`): UP_CARRIER?, H_METHOD, H_PATH, UP_SCOPE?,
            /// PAIR*, UP_BODY. Mid-stream: UP_BODY*, UP_MSG*, UP_END, UP_CUT. 0x0107..=0x0109 are retired.
            UP_BODY = 0x0104;
            UP_END = 0x0105;
            UP_CUT = 0x0106;
            /// further upstream exchanges (a client-capability ladder, list-then-call checks, a choice of carrier per attempt).
            UP_NEW = 0x010A;
            /// framed duplex messages, to the client (exchange 0) and upstream (the session's exchange 0).
            MSG = 0x010B;
            UP_MSG = 0x010C;
            /// core records, the plane's own namespace (§12.5). LOOKUP_HIT is core-built input only.
            LOOKUP = 0x010D;
            LOOKUP_HIT = 0x010E;
            STORE = 0x010F;
            DELETE = 0x0110;
            /// plane-originated delivery (push notifications). PUSH_URL is text, nested in PUSH only.
            PUSH = 0x0111;
            PUSH_URL = 0x0112;
            /// PUSH-CORE, additive: nested in PUSH only, at most once, after PUSH_URL. U32Rec: the `$trust` handle
            /// of an operator CA in this instance's bound settings (a D_TRUST_PATH position). Core resolves it when
            /// the push is queued, and the delivery then trusts ONLY that CA's roots, never the public roots beside
            /// it. Absent = the public roots. A handle the instance's settings do not hold queues nothing.
            PUSH_TRUST = 0x0166;
            /// PUSH-CORE, additive: nested in PUSH only, at most once. TEXT, 1..=128 bytes: the plane's own reference
            /// for this delivery (for a task plane: busbar's task id). Core audits the delivery's outcome under it and hands the
            /// outcome back with admin(ADMIN_PUSH_OUTCOME). Absent = the plane is told nothing.
            /// DATA-PUSH-HELD-TARGET: a PUSH whose tail OPENS with PUSH_REF is a held push, the one push a DATA unit
            /// (an anonymous callback among them) states: tail = PUSH_REF, BODY, nothing else (no address, method or
            /// header is expressible). Its PUSH_REF text is the target's reference (32 lower-case hex digits), a dot,
            /// then the task the target was set for (1..=128 bytes). Core resolves it in memory (never a store read on
            /// the request), refuses an unknown, expired or other instance's reference alike, a task that is not the
            /// target's, a body over its cap and a reference over its delivery rate, and answers in P_PUSH. At most
            /// one per answer; never in a tick. In PUSH_TARGET, PUSH_REF is the task.
            PUSH_REF = 0x0167;
            /// DATA-PUSH-HELD-TARGET: set or delete a held push target (PushTargetRec + nested); also core's answer
            /// record for it in P_PUSH (PushAns + TEXT). A call record, numbered from the interface move's tag table.
            PUSH_TARGET = 0x0200;
            /// per-session timer (keepalives, protocol timeouts).
            WAKE_AT = 0x0113;
            /// `render` inputs: REFUSAL (RefusalRec + text) and CAT_MEMBER* (the catalog members core shows).
            REFUSAL = 0x0114;
            /// carrier, per-call down-scope (text, space-separated). Round 22: a fact about the call, stated
            /// whenever the plane derives one; core hands it to auth `outbound` as O_SCOPE only for a STYLE_SCOPE
            /// binding and drops it otherwise (the plane never learns which).
            UP_CARRIER = 0x0116;
            UP_SCOPE = 0x0117;
            /// core-resolved intents and their core-built answers (delivered as FROM_CORE pieces).
            ENTITLE = 0x0119;
            ENTITLE_ANS = 0x011A;
            RENDEZVOUS = 0x011B;
            EX_MSG = 0x011C;
            /// session lifetime.
            DETACH = 0x0123;
            SIGNAL = 0x0124;
            FINISH = 0x0125;
            /// atomic record commit (intent) and its core-built answer.
            COMMIT = 0x012C;
            COMMITTED = 0x012D;
            /// trust book (§12.14): SIGHT intent, TRUST intent and its answer, nested pieces.
            SIGHT = 0x012E;
            TRUST = 0x012F;
            TRUST_ANS = 0x0130;
            TR_PARTY = 0x0131;
            TR_ITEM = 0x0132;
            TR_CATALOG = 0x0133;
            TR_ITEM_STATE = 0x0134;
            /// Round 7, TRUST_VERIFY pieces (BYTES shape): the signed payload and the signatures array.
            TR_PAYLOAD = 0x0146;
            TR_SIGNATURES = 0x0147;
            /// shared upstream channels (§12.19): CHANNEL intent (ChanRec + key, then head records for HTTP),
            /// CH_READY (U32Rec exchange; tail after it: nested TEXT handed to later attachers), DEMUX answer.
            CHANNEL = 0x0135;
            CH_READY = 0x0136;
            DEMUX = 0x0137;
            /// per-attempt outcome (AttemptRec + reason), compliance audit row (AuditRec + action + resource).
            ATTEMPT = 0x0138;
            AUDIT = 0x0139;
            /// Plane 2.0, additive: the server-issued handle this session acts on (a protocol session-id header,
            /// a task id), as TEXT, 1..=128 bytes (the key-text bound of the IF's SIGNAL and CHANNEL
            /// keys). Request and FROM_CORE piece answers only. For a caller the chain verified it changes
            /// nothing: the caller's scope stays its own subject's. For the anonymous caller (one subject
            /// every caller of an open chain shares) it is the caller reference: every caller-scoped intent
            /// of the session (LK_CALLER, REC_CALLER, a caller SIGNAL, a CHANNEL's subject) runs in the
            /// scope core derives from the handle alone, so a record one anonymous caller made is reached
            /// only by presenting its handle. A handle the plane mints comes from the host's randomness
            /// (`random`, 16 bytes or more). A session states one handle; a second, different one leaves the
            /// anonymous caller with no scope for the rest of the session. Without one the anonymous
            /// caller's caller-scoped intents are refused, the host never asked.
            HANDLE = 0x0165;
            /// INTERFACE-MOVE row 2 (RUN-ONCE-BILLING): the USAGE rows of this answer are the final usage of the run
            /// named here, billed once to the run's creator, never to the answering request. Nested: WK_REF (the run
            /// id: the reference its WORK_OPEN answered, 1..=128 bytes), then RU_EVIDENCE (32 bytes: the digest of
            /// the provider's terminal snapshot the plane read; recorded, never compared). At most one per answer,
            /// in any answer that may state USAGE; only from an image that opened that work. USAGE rows without it
            /// bill the answering request as before.
            /// Rows of the plane's declared fee-unit classes are the answering request's fee report and stay on it;
            /// only the other rows are the run's usage.
            /// An answer to an RQ_RECOVERY request states no fee-unit row (BadRecords).
            RUN_USAGE = 0x0201;
            RU_EVIDENCE = 0x0203;
            /// Nested in WORK (WORK_OPEN only), after WK_TARGET: U32Rec, the run's lifetime in seconds.
            WK_LIFETIME = 0x0204;
            /// Round 10: EMIT (EmitRec + bytes, §12.23); WORK intent, its core-built answer and its nested
            /// texts (WK_TARGET: path + query, ≤ 512 bytes; WK_REF: reference text, ≤ 128 bytes; §12.24).
            EMIT = 0x0149;
            WORK = 0x014A;
            WORK_ANS = 0x014B;
            WK_TARGET = 0x014C;
            WK_REF = 0x014D;
            /// Round 12: core-built ChainState after an LK_CHAIN LOOKUP's hits (P_LOOKUP).
            CHAIN_STATE = 0x014E;
            /// Round 16: the destination-judge intent (JudgeRec + destination text) and its core-built answer.
            JUDGE = 0x0151;
            JUDGE_ANS = 0x0152;
            /// R6a (#257, IF r35): core-built P_CHANNEL answer: `ChanAttach` + the CH_READY tail, one record.
            CH_ATTACH = 0x0153;
            /// describe: D_ROUTE* (RouteRec + path pattern), D_PROVIDER_PROTOCOL* (TEXT: a provider-entry
            /// `protocol` word this plane serves, ≤ 128 bytes of `[A-Za-z0-9._-]`; core treats the word as
            /// opaque: it matches it, never interprets it), D_TICK_S (U64Rec: the period core calls
            /// admin(ADMIN_TICK); absent = never). The ledger things are generic (`records::tag::D_LEDGER`).
            /// Round 13: D_PROVIDER_SCHEMA (UTF-8 JSON Schema, the D_SCHEMA draft) = the keys this plane owns in a
            /// `providers:` entry; at most one (§8.6 provider keys).
            D_ROUTE = 0x0180;
            D_TICK_S = 0x0182;
            D_PROVIDER_SCHEMA = 0x0185;
            /// Round 8, describe: the OpenAPI path fragment of this plane's ROUTE_ADMIN routes (UTF-8 JSON object:
            /// keys = those routes' path patterns relative to the instance's admin mount, plus an optional
            /// `components` key; values = OpenAPI path items). Required, non-empty and covering exactly the
            /// ROUTE_ADMIN paths when any route has ROUTE_ADMIN; forbidden otherwise (DescribeInvalid). Today's
            /// ADMIN_OPENAPI text, unchanged.
            D_ADMIN_OPENAPI = 0x0184;
            /// RouteHeaderRec followed by nested TEXT resource kinds.
            /// E.9: keep, implemented by a plane: the kinds a route with SCOPE_SELECTED names,
            /// with `select_resources` and the RESOURCE_* records below. Used by nothing else.
            D_ROUTE_RESOURCES = 0x0199;
            /// Plane 2.0, required, exactly one per D_ROUTE id: RouteAdmissionRec (four little-endian u32:
            /// route, scope, money, callers) + the walk-kind text. scope: 1 none | 2 walk | 4 selected (2|4
            /// allowed; the kinds of "selected" are the route's D_ROUTE_RESOURCES). money: 1 none, 2 unit.
            /// callers: 1 shared, 2 distinct. The load rules are `vocab::route1::check`.
            D_ROUTE_ADMISSION = 0x019A;
            /// Plane 2.0, additive, optional, at most once: the plane's session ceiling (U64Rec, whole
            /// seconds, 1..=u64::MAX / 1e9 so the engine's nanosecond clock holds it). The longest an
            /// upgraded session of this plane lives, counted from its request: the value its
            /// protocol's specification states, or the plane's own documented default. The engine
            /// enforces exactly this and borrows no number of its own; a plane that states none has
            /// no engine ceiling on its sessions. A describe written without it still loads.
            D_SESSION_CEILING_S = 0x019C;
            /// Plane 2.0, additive, optional, one item per kind: a scope kind this plane checks a
            /// caller's grant under (its ENTITLE asks) that no route's admission states, neither a
            /// walk kind nor a D_ROUTE_RESOURCES kind. Tail = the kind text (the generic scope-kind
            /// grammar, `resource_admission::valid_kind`); a kind stated twice is DescribeInvalid.
            /// Core declares each such kind with the kinds its routes state, before it judges
            /// `role_bindings.*.allowed_<kind>s` and a key's grants, so the grant the plane checks can
            /// be written per name (least privilege). It names a kind, never a grant or a default: a
            /// caller granted no name of the kind is still refused by the plane's ask. A describe
            /// written without it still loads.
            D_CHECKED_KIND = 0x019D;
            /// Plane 2.0: the plane-only describe items that left the core contract (the generic 0x004A,
            /// 0x004B and 0x004D are retired there). D_PUBLIC_URL_PATH: the config position where core writes
            /// its top-level `public_url` (a JSON string or `null`) before schema validation, `check` and
            /// `open`; at most once; the operator may not write that position. D_CALLER_UPSTREAMS_PATH: the
            /// position where core writes, as a sorted JSON array of strings, the names of the configured
            /// upstreams whose outbound binding resolved to the caller's own connection; same rules.
            /// D_UPSTREAM_PATH: RFC 6901 pointer to this plane's registrations; the final decoded token is
            /// `*` (object members), with no earlier wildcard; at most four; duplicates and ancestor overlap
            /// refuse describe. Core consumes url, command, tls, auth, upstream_credentials and allow_private
            /// at each member, and its `hooks`, before schema, `check` and `open`.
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
            /// 1.6.0, forward binding facts (in a RESOURCE_FORWARD; `resource_admission::Forward`): the
            /// member group, the provider-entry protocol word and the upstream's own name for the member.
            RESOURCE_GROUP = 0x017B;
            RESOURCE_PROTOCOL = 0x017C;
            RESOURCE_UPSTREAM_NAME = 0x017D;
            /// 1.6 growth (media sessions), core-built: StreamKindRec + the opening's word, the first record after
            /// the stream's U64Rec in a rendezvous stream's one P_HEAD piece on a D_ROUTE_MEDIA route. Never in
            /// an answer.
            STREAM_KIND = 0x017E;
            /// The member-set health intent (MemberSetRec + the set name) and its core-built answer (MemberSetAns,
            /// flag P_SET).
            MEMBER_SET_HEALTH = 0x0174;
            MEMBER_SET_HEALTH_ANS = 0x0175;
            /// A1 open request body (plane 1.0, additive): an empty record, allowed only in exchange 0's `upstream`
            /// answer of a message session whose far-end carrier has no messages (not a message carrier); anywhere
            /// else FAULT BadRecords. Core opens that exchange's body and does not end it: the head states no
            /// body length, the opening UP_BODY goes out without an end, each later UP_MSG is sent as body bytes,
            /// and only UP_END ends the body (END_STREAM); UP_CUT and every other exit reset it. It rides only a
            /// session that states S_MULTIPLEX, else the attempt fails UnsentOpenRefused. 0x0176 is OUTPUT, 0x0177 OUTPUT_UNREAD.
            UP_OPEN = 0x0178;
            /// Session-bound CREDENTIAL Need and its matching result in P_CREDENTIAL.
            CREDENTIAL = 0x0179;
            CREDENTIAL_ANS = 0x017A;
            /// 1.6 growth (E01), describe: the one root config key this plane owns (TEXT,
            /// `[a-z][a-z0-9_]{0,31}`; at most one). Core hands the whole block under that key to the plane,
            /// opaque, and reads none of it beyond its own reserved keys.
            D_ROOT_TERM = 0x019E;
            /// 1.6 growth, describe: a legacy root key migrate moves into this plane's block. Nested, in order:
            /// AR_FROM (TEXT ≤ 128: the legacy dotted path) and AR_INTO (TEXT ≤ 128: the dotted path inside the
            /// block). At most 32.
            D_ADOPTS_ROOT = 0x019F;
            AR_FROM = 0x01A0;
            AR_INTO = 0x01A1;
            /// 1.6 growth, describe: RouteCallerRec, the caller class of one D_ROUTE id (CALLER_*), exactly one
            /// per route (1.6.0: required; a route without one is DescribeInvalid).
            D_ROUTE_CALLER = 0x01A2;
            /// 1.6 growth, describe: a capacity name this plane may state in W_NEEDS (TEXT,
            /// `[a-z][a-z0-9_.]{0,63}`; at most 32). Core compares it with the member's `capacity.<name>` tag.
            D_WANT_KEY = 0x01A3;
            /// 1.6 growth, describe: KeyDeclRec + TEXT name (`[a-z][a-z0-9_.]{0,63}`): a fact key in
            /// FACT_KEY_FIRST..=FACT_KEY_LAST and its name; flags FK_*. At most 64.
            D_FACT_KEY = 0x01A4;
            /// 1.6 growth, describe: RouteHeaderRec (route, 0), no tail: core renders every refusal on that route,
            /// those decided before the plane is called included, through `render(RENDER_REFUSAL)`. Absent: core's
            /// neutral envelope. At most one per route.
            D_REFUSAL_ENVELOPE = 0x01A5;
            /// 1.6 growth, describe: a projection key this plane may state as PROJECT_FIELD (TEXT,
            /// `[a-z][a-z0-9_.]{0,63}`; at most 64).
            D_PROJECT_KEY = 0x01A6;
            /// 1.6 growth, describe: the name of the content document this plane states as CONTENT and accepts
            /// in `rewrite` (TEXT, `[a-z0-9][a-z0-9.+-]{0,63}`; at most one).
            D_CONTENT_TYPE = 0x01A7;
            /// 1.6 growth, intent: IssueRec + nested IR_RESOURCE, IR_RECORD?. Core issues, seals and stores a
            /// credential for the verified caller, good only for the named resource (ISSUE_ONCE: single use,
            /// consumed on every replica). Answered by I_ISSUED (P_ISSUED).
            I_ISSUE_FOR_RESOURCE = 0x0154;
            /// Core-built: IssuedRec + the credential text (status 0), else a generic REFUSED code.
            I_ISSUED = 0x0155;
            /// Nested in I_ISSUE_FOR_RESOURCE: TEXT `<kind>:<value>` (≤ 256 bytes), a resource of a kind this
            /// plane declared.
            IR_RESOURCE = 0x0156;
            /// Nested in I_ISSUE_FOR_RESOURCE: bytes (≤ MAX_ISSUED_RECORD) core keeps with the credential and
            /// hands back once with the request that presents it.
            IR_RECORD = 0x0157;
            /// 1.6 growth, `render(RENDER_CATALOG)` input: one granted member of the route's walk kind (TEXT).
            CAT_MEMBER = 0x0158;
            /// 1.6 growth: TEXT protocol word, after UP_CARRIER or nested in UP_NEW; core picks the client
            /// transport whose D_PROTOCOL equals it (the carrier is then CARRIER_DEFAULT).
            T_PROTOCOL = 0x0159;
            /// 1.6 growth: TEXT absolute URL (≤ 2,048 bytes) after a REFUSAL whose code is R_CONNECT_REQUIRED:
            /// the opaque core address where the caller consents to the upstream connection. The plane renders it.
            RF_CONNECT_URL = 0x015A;
            /// 1.6 growth, `request` answer under RQ_PROJECT: pair shape, a D_PROJECT_KEY name → TEXT value
            /// (≤ 1,024 bytes). Each declared name at most once per answer (at most 64 names, so at most 64 KiB);
            /// a name stated twice, or one not declared, is a plane fault (`busbar_hook_project_over_cap_total`).
            PROJECT_FIELD = 0x015B;
            /// 1.6 growth, `request` answer under RQ_PROJECT: the content document (≤ 4 MiB) of D_CONTENT_TYPE. ONE
            /// document per answer: one CONTENT or one CONVERSATION, never both, never twice; past that, or over
            /// 4 MiB, the answer is a plane fault. A request body may be 32 MiB: a plane whose document would pass
            /// the cap cuts it and states PJ_TEXT_COMPLETE = 0 (`request_text_complete` false), so a hook that
            /// needs the whole text can refuse; it never faults on a legitimate request. A hook REWRITE of a
            /// CONTENT is held to the same 4 MiB.
            CONTENT = 0x015C;
            /// OUTPUT-GATE, request or `piece` answer of a unit whose request carried RQ_OUTPUT: the output document
            /// (≤ 4 MiB) of D_OUTPUT_CONTENT_TYPE, at most once per answer, stating the facts of the client
            /// records that answer carries (the delta since the plane's last OUTPUT of the attempt). A whole
            /// answer states it once, with the to-client END. A streamed answer states it with every answer
            /// that carries client records (BODY, MSG) or the END. Core holds the attempt's client records
            /// in a window (the smallest `output_window_bytes` of the unit's output gates): when the held
            /// bytes reach it, or at END, it gates the window's OUTPUT documents as their concatenation in
            /// order, led by the previous window's last one (the overlap), then releases the window or ends
            /// the stream with the refusal; what an earlier window released stays released. So a plane's
            /// output type is one whose concatenation is a document of that type (a JSON text sequence). A
            /// window without any OUTPUT is refused (fail closed). OUTPUT in an answer with neither client
            /// records nor the END is a fault. A plane that declared no output type states none.
            OUTPUT = 0x0176;
            /// OUTPUT-GATE, request or `piece` answer of a unit whose request carried RQ_OUTPUT (empty body, at most once per
            /// answer, beside its client records): this answer hands the client content its OUTPUT does not state
            /// (an image, audio, a block the plane does not represent). A plane that cannot state what it hands out
            /// says so here and never leaves it out of OUTPUT silently. Core refuses the window that holds it
            /// (the output gates are not asked: they cannot read it). On a unit with no output gate it is never
            /// stated.
            OUTPUT_UNREAD = 0x0177;
            /// 1.6 growth, describe: a legacy name of one of this plane's classes, for migrate. Nested, in order:
            /// LG_FROM (TEXT ≤ 64: a 1.5.5 column, rate-card field or API member name) and LG_CLASS (TEXT: one of
            /// this plane's D_USAGE_CLASS names). An LG_FROM `<rate-card field>.<1.5.5 protocol word>` names the
            /// class 1.5.5 billed that field's tokens in on that protocol: migrate converts a lane's field by the
            /// row for the lane's 1.5.5 protocol, refuses a lane whose protocol has none, and refuses an omitted
            /// field the plane gives a class but qualifies by no protocol. At most 64. An unqualified 1.5.5 lane belongs to the one plane
            /// that declares any; two such planes are refused at registry add.
            D_LEGACY_CLASS = 0x01A8;
            LG_FROM = 0x01A9;
            LG_CLASS = 0x01AA;
            /// 1.6 growth (DESIGN-REFINE section 14), describe: RouteHeaderRec (route, 0) + TEXT name
            /// `[a-z][a-z0-9_]{0,31}`: the entry span core opens around an arrival on that route. Core builds
            /// one callsite per stated name when it binds the routes, with no field (the route pattern's
            /// placeholders are not the span's); it reads no word of the name. At most one per route; the route must be a declared
            /// D_ROUTE; `forward` and `forward_once` are core's own spans and are DescribeInvalid. Absent: the
            /// route opens no entry span (core's `forward` alone). A describe written without it still loads.
            D_ROUTE_SPAN = 0x01AB;
            /// 1.6 growth, describe: U64Rec, at most once, 1..=u64::MAX: how many records stored with LK_RETAIN
            /// core keeps for one instance of this plane, across every caller scope, the oldest-written out
            /// first (the number the plane's own documentation states). Absent: an LK_RETAIN STORE fails. A
            /// describe written without it still loads.
            D_RETAIN_MAX = 0x01AC;
            /// 1.6 growth (OBS-HEADER-ENTRY), describe: one head-field rule of the entry-span choice, which
            /// reads head fields first, then the path (docs/observability.md). Nested, in order: HS_FIELD
            /// (TEXT: a head field name, `[a-z0-9-]`, 1..=128 bytes), HS_PREFIX? (TEXT, 1..=128 bytes: the
            /// field value's first bytes, exactly; absent = any value), HS_SPAN? (TEXT, D_ROUTE_SPAN's grammar:
            /// the entry span the rule opens; absent = the arrival opens none) and HS_ROUTE+ (HeadRouteRec:
            /// each declared route the rule is read on, at most once). On an arrival core reads the rules
            /// stated for its route in describe order: the first whose field the arrival carries (its first
            /// value starting with HS_PREFIX) decides, HS_SPAN or, where `own` = 1, the route's own
            /// D_ROUTE_SPAN; no rule deciding, the route's D_ROUTE_SPAN. Core reads no word of a name, field
            /// or prefix, and records no field of a rule's span. At most 64. A describe written without it
            /// still loads, and its routes open their D_ROUTE_SPAN alone.
            D_HEAD_SPAN = 0x01AD;
            HS_FIELD = 0x01AE;
            HS_PREFIX = 0x01AF;
            HS_SPAN = 0x01B0;
            HS_ROUTE = 0x01B1;
            /// 1.6 growth, describe: a top-level config section this plane requires a document to carry
            /// (TEXT, `[a-z][a-z0-9_]{0,31}`, a core section's key such as `providers` or another plane's
            /// root term; none twice). A document that omits it is refused at read with the config
            /// grammar's own missing-field text for it (`PlaneDeclaration::required_config_sections`).
            /// The next free number after HS_ROUTE. A describe written without it still loads and
            /// requires nothing.
            D_REQUIRES_SECTION = 0x01B2;
            /// 1.6 growth (DESIGN-REFINE MONEY-DECLARED-UNITS), describe: the money units one route may
            /// charge. Body: the D_ROUTE id (u32 little-endian), then each name as one length byte and its
            /// text, every name one of this plane's D_USAGE_CLASS names, none twice. Valid only on a route
            /// whose D_ROUTE_ADMISSION states MONEY_UNIT; at most one per route (`vocab::route1::charges`).
            /// Absent on a MONEY_UNIT route: the route charges every declared class (fails closed). Present
            /// with no name: a counted unit, judged by grant, rate limits and audit, never priced, never
            /// refused for a budget and settled at exactly nothing. A describe written without it loads.
            D_ROUTE_CHARGES = 0x01B3;
            /// 1.6 growth (D6), describe, additive, at most once: the plane's mount, the path below core's
            /// `public_url` at which this plane instance is one protected resource. TEXT, 2..=128 bytes: `/`
            /// then one or more `/`-separated segments of RFC 3986 unreserved characters
            /// (`[A-Za-z0-9._~-]`), none empty, `.` or `..`, no trailing `/`. Core binds every route of the
            /// instance to the RFC 8707 resource indicator `<public_url><mount>` unless the operator wrote
            /// the instance's audience, and writes the mount for `{mount}` in a bound auth instance's
            /// D_CHALLENGE. With no `public_url` configured no resource can be named, and a route that
            /// reads a caller's credential is not mounted: it is never served unbound. Absent: the plane
            /// states no resource. A describe written without it still loads.
            D_MOUNT = 0x01B4;
            /// OUTPUT-GATE, describe: the name of the output document this plane states as OUTPUT (TEXT,
            /// `[a-z0-9][a-z0-9.+-]{0,63}`; at most one): what its unit answered (the content
            /// its IR holds), built from that IR, never from
            /// wire bytes. Absent: the plane cannot state its output, and an output gate attached to a
            /// scope it serves is refused at load. A describe written without it still loads.
            D_OUTPUT_CONTENT_TYPE = 0x01B5;
            /// 1.6 growth (SESSION-BUDGET-CUT, SESSION-DRAIN), describe, additive, at most once, empty body:
            /// this image answers core's end-with-reason (`piece(FROM_CORE, 0, P_ENDING, EndingRec)`) and
            /// low-balance notice (`piece(FROM_CORE, 0, P_LOW_BALANCE, LowBalanceRec)`) on its live sessions.
            /// Absent: core sends neither and ends a held unit exactly as before (no last message from the
            /// plane). A describe written without it still loads.
            D_ENDING = 0x01B9;
            /// D168, additive describe fact: U32Rec (value = a declared Walk route's id, _r = 0), no tail,
            /// at most once per route. The route serves even when its configured walk has no member
            /// (for example a protocol's initialization and empty catalogue). This changes only the
            /// empty-walk mount decision; caller verification, grants and money remain the route's
            /// own admission. Absent: the existing mount rule applies.
            D_ROUTE_EMPTY_WALK = 0x01BA;
            /// Optional TEXT, once: a D_PROVIDER_PROTOCOL word to use for an inline registration with no
            /// protocol. Opts the image into receiving the resolved `protocol` in each registration's lifecycle
            /// settings. A named registration takes its provider's protocol. Target's protocol field (including
            /// probes) carries the same word. Core writes only authored protocol fields back to configuration.
            D_REGISTRATION_DEFAULT_PROTOCOL = 0x01BB;
            /// 1.6.0, describe: a provider-entry `protocol` word this plane serves (TEXT, ≤ 128 bytes of
            /// `[A-Za-z0-9._-]`, each word once). Core treats the word as opaque: it matches a provider
            /// entry's `protocol` against it, hands it back in Target's protocol field and labels its own series
            /// with it; it never compares it to a word of its own.
            D_PROVIDER_PROTOCOL = 0x01BC;
            /// 1.6.0, describe, repeatable, at most one per word: the outbound binding a keyed provider
            /// entry speaking this word takes when it states no `auth:`. Nested, in order: TEXT protocol
            /// word (one of this image's D_PROVIDER_PROTOCOL words), TEXT style word
            /// (`[a-z0-9][a-z0-9-]{0,63}`), TEXT settings (one JSON object, ≤ 4096 bytes). Core binds
            /// `{style, settings}` opaque: the style resolves to the admitted auth-kind instance declaring
            /// it; core never reads the settings. Anything else is DescribeInvalid.
            D_PROTOCOL_AUTH = 0x01BD;
            /// 1.6 growth (D287), describe, additive: one metric word the plane owns on core's series.
            /// Nested, in order: ML_SLOT (TEXT: the slot core names, `busbar_contract::plane::metric_labels`:
            /// `member_set_label`, `member_label`, `producer_drive` or `help.<family>`, at most 128 bytes)
            /// and ML_WORD (TEXT, 1..=1024 bytes, no control character; a metrics label name for the
            /// three named slots). Each slot at most once. Core reads the words of the fallback plane and
            /// spells none of them itself. Absent: the plane states no metric word. A describe written
            /// without it still loads.
            D_METRIC_LABEL = 0x01B6;
            ML_SLOT = 0x01B7;
            ML_WORD = 0x01B8;
            /// 1.6 growth (media sessions, a declared plane capability), describe: RouteMediaRec, no tail, at
            /// most one per D_ROUTE id (a declared route). The route opens media sessions: a session on it may
            /// state RENDEZVOUS RV_ACCEPT at most `accepts` times (1..=1), and RV_REMOTE only with MS_REMOTE,
            /// after an accept, for an exchange opened CARRIER_DATAGRAM whose opening is `mirror` = that accepted
            /// client exchange. MS_MIRROR_ONLY: the route's datagram legs open by `mirror` only, never by
            /// `media`/`channel` lines. MS_REMOTE needs MS_MIRROR_ONLY; any other flag bit, `accepts` outside
            /// 1..=1 or `_r` != 0 is DescribeInvalid (`describe.route_media`). A route without the item states no
            /// RENDEZVOUS (default closed), and core states STREAM_KIND only on a route with it.
            D_ROUTE_MEDIA = 0x01C9;
            /// 1.6 wave 2 (SECURITY, Z2-16), describe, additive, at most 64: one client head field name this plane
            /// reads. Body: TEXT, a lowercase exact name `[a-z0-9-]{1,128}`, or such a name with exactly one `*` as its
            /// last byte (a prefix; at least one byte before it). No duplicate (`head_read_ok`). Core lends the plane
            /// a client head field only if it matches an item here. A plane that states none is lent no client head
            /// field (fail closed); a field that is also a declared credential carrier is never lent, whatever is
            /// stated. A bad body, a 65th item or a duplicate is DescribeInvalid (`describe.head_read`).
            D_HEAD_READ = 0x01CA;
            /// 1.6 wave 2 (SECURITY + money, RETRO-ISSUE-GATE G2), describe, additive: U32Rec (value = a declared
            /// route's id, _r = 0), no tail, at most once per route. The route's units ISSUE: each may ask core to
            /// issue a credential (I_ISSUE_FOR_RESOURCE). For a unit of such a route core judges, BEFORE money and
            /// before any dial, that the caller issues as itself (the route has a ticket desk; the identity is not
            /// ticket-admitted, not anonymous, not delegated) and reserves one ticket-quota place (released if no
            /// issue): a refusal is pre-money, audited, nothing dialled, nothing billed. An issue on a route that does
            /// not state the item is refused (reason undeclared_route). The route must be a data route (no ROUTE_*
            /// class bit) whose caller class is CALLER_HOLDER; an undeclared route, another class, a second item for
            /// one route or `_r` != 0 is DescribeInvalid (`describe.route_issues`). Absent: no route of the plane
            /// issues.
            D_ROUTE_ISSUES = 0x01CB;
            /// 1.6 growth (BYOK rule 1, INTERFACE-MOVE row 15), describe, repeatable: one head field a caller may
            /// present ITS OWN upstream credential on for a protocol this plane serves (a provider key, BYOK). Body: the auth
            /// kind's carrier grammar, reused: Pod `auth::CarrierRec` (place CF_HEADER only; flags 0, no CF_PROOF), then nested
            /// TEXT protocol word (one of this image's D_PROVIDER_PROTOCOL words), `auth::DC_FIELD` (lowercase
            /// `[a-z0-9_-]{1,128}`), `auth::DC_SCHEME`? (only `Bearer`, and only on `authorization`: the reading core's
            /// carrier parser gives that field). At most [`CALLER_CARRIERS_PER_PROTOCOL`] per word, in preference order, no
            /// field twice for one word. Core fixes ONE carrier per Caller-source member at assembly (the first the
            /// route's data chain does not declare as D_CARRIER; all consumed or none declared = refused), strips every
            /// declared caller carrier from the head the plane and the upstream receive, and reads only the chosen one's
            /// value, at its one resolution point. Anything else is DescribeInvalid (`describe.protocol_caller_carrier`).
            /// Absent: no protocol of the plane can be a Caller source.
            D_PROTOCOL_CALLER_CARRIER = 0x01CD;
            /// DATA-PUSH-HELD-TARGET (interface move row 9), describe, additive, at most once, empty body: this
            /// plane's sessions state PUSH_TARGET and the held PUSH. Core assembles held push for the instance
            /// (its in-memory target table and the cold-path refresh that keeps it current) only when it is
            /// stated; absent, the instance has no held push at all (no table, no timer, no store scan) and a
            /// PUSH_TARGET or held PUSH it states is answered R_UNSUPPORTED. A body or a second item is
            /// DescribeInvalid (`describe.held_push`). A describe written without it still loads.
            D_HELD_PUSH = 0x01CE;
            /// PT2b F13G (SECURITY, Z2-35 old-key bypass), describe, at most 16 (`REWRITE_KEYS_MAX`): one top-level
            /// key a hook's REWRITE document may carry for this plane, a key the plane's `rewrite` applies. Body:
            /// TEXT, `[A-Za-z][A-Za-z0-9_-]{0,63}` (`rewrite_key_ok`), no duplicate. Core hands the plane a REWRITE
            /// only when it is one JSON object (whitespace around it only) whose every top-level key is one stated
            /// here; any other REWRITE is the rewriting hook's failure (its fallbacks, then its `on_error`), counted,
            /// coded BUSBAR-6021 and never handed to the plane. Core reads no word of a key. A plane that states
            /// none is handed no REWRITE at all (fail closed). A bad body, a 17th item or a duplicate is
            /// DescribeInvalid (`describe.rewrite_key`).
            D_REWRITE_KEY = 0x01CF;
            /// 1.6 growth, describe: RFC 6901 pointer (same grammar and rules as D_UPSTREAM_PATH) to this plane's
            /// member groups. Core applies its group settings (breaker, on_exhausted, affinity, gates, tier) there
            /// and names no group key of its own. At most four.
            D_GROUP_PATH = 0x4003;
            /// 1.6 growth, describe: the config position (same rules as D_PUBLIC_URL_PATH) where core writes
            /// the auth facts its configuration binds to this instance's routes, before schema validation,
            /// `check` and `open`: a JSON object, one member per route a credential is presented on (its
            /// decimal D_ROUTE id), its value the route's chain in order, each `{"instance", "carriers":
            /// [{"place": "header"|"query"|"cookie", "field", "scheme"?, "proof"?}], "challenge"?}` (what the
            /// member's image states: D_CARRIER, D_CHALLENGE text unwritten; core's `keys`
            /// member its key carriers). Field names and scheme words only, never a credential or a setting.
            /// At most once; the operator may not write that position.
            D_ROUTE_AUTH_PATH = 0x4004;
        }
        consts {
            REQUIRED: u64 = 0b1111;
            FROM_CLIENT: u32 = 1;
            FROM_UPSTREAM: u32 = 2;
            FROM_CORE: u32 = 3;
        /// piece flags. FROM_CLIENT/FROM_UPSTREAM: HEAD (records: H_STATUS + PAIR*), BODY, END, TRAILERS
        /// (PAIR*), ERROR (upstream failed after the client response began; bytes = one REFUSAL record to
        /// render in-stream), TEXT/BINARY + FIN (one duplex message or fragment; FIN = last fragment).
        /// A plane that withholds END after the client response began (its ERROR answer, or any later one,
        /// states none) has the caller's response cut: core hands on what was written, then ends the
        /// transfer as failed, never in order, ends the session with `end` and settles the unit as served
        /// on the USAGE it stated (usage the cut kept it from reading is USAGE_UNREAD UR_TRUNCATED); the
        /// withheld END is no plugin fault and feeds the member's breaker no failure.
        /// On a rendezvous or CARRIER_DATAGRAM exchange, bytes start with one U64Rec (the stream id).
            P_HEAD: u32 = 1;
            P_BODY: u32 = 2;
            P_END: u32 = 4;
            P_TRAILERS: u32 = 8;
            P_ERROR: u32 = 16;
            P_TEXT: u32 = 32;
            P_BINARY: u32 = 64;
            P_FIN: u32 = 128;
        /// FROM_UPSTREAM P_HEAD bytes: H_STATUS, PAIR*, then core-written generic FACT(FACT_TLS_PIN)? and
        /// FACT(FACT_TLS_CLIENT_ID)? (§4.1) for an upstream with a configured pin / client identity.
        /// FROM_CORE (exchange 0 unless noted): LOOKUP results (LOOKUP_HIT*), a STORE/DELETE not applied
        /// (bytes = the key), the WAKE_AT time passed (empty), ENTITLE_ANS*,
        /// a SIGNAL's key (round 18: with P_TEXT set, the bytes are instead one DX_BROADCAST channel message,
        /// §12.19), the client went away while DETACHed (empty). P_RENDEZVOUS: exchange = the
        /// rendezvous exchange, bytes = the local description text; P_RV_FAILED: bytes = one REFUSAL.
        /// P_COMMITTED: COMMITTED*. P_TRUST: TRUST_ANS*. P_CHANNEL: exchange = the attached exchange,
        /// bytes = exactly one CH_ATTACH record (ChanAttach + tail); a channel that died mid-session arrives as P_ERROR on that exchange.
            P_LOOKUP: u32 = 0x100;
            P_STORE_FAILED: u32 = 0x200;
            P_TIMER: u32 = 0x400;
            P_ENTITLE: u32 = 0x800;
            P_RENDEZVOUS: u32 = 0x1000;
            P_RV_FAILED: u32 = 0x2000;
        /// 1.6.0: 0x4000 and 0x1_0000 were the FROM_CORE bits of the retired ticket-mint and caller-connect
        /// answers, 0x8000 that of the retired host-signing answer (INTERFACE-MOVE row 8). Core never sets
        /// them; the names stay only so the bits are never reused.
            P_MINTED: u32 = 0x4000;
            P_SIGNED: u32 = 0x8000;
            P_CONNECT: u32 = 0x1_0000;
            P_SIGNAL: u32 = 0x2_0000;
            P_CLIENT_GONE: u32 = 0x4_0000;
            P_COMMITTED: u32 = 0x8_0000;
            P_TRUST: u32 = 0x10_0000;
            P_CHANNEL: u32 = 0x20_0000;
        /// P_OBSERVED (0x40_0000) was the FROM_CORE bit of the retired usage-observation answers (INTERFACE-MOVE
        /// row 2): core never sets it; the name stays only so the bit is never reused. P_EXHAUSTED (exchange 0): core
        /// stopped trying after the plane's ATTEMPT(RETRY|HARD) verdicts (walk exhausted, deadline, or policy);
        /// bytes = one REFUSAL (generic code from §12.15); the plane answers the client now (RESPOND..END),
        /// and may render the last upstream failure it holds in its session, in the client's protocol.
        /// Round 10: P_WORK: WORK_ANS*, in intent order. Round 16: P_JUDGED: JUDGE_ANS*, in intent order.
            P_OBSERVED: u32 = 0x40_0000;
            P_EXHAUSTED: u32 = 0x80_0000;
            P_WORK: u32 = 0x100_0000;
            P_JUDGED: u32 = 0x200_0000;
        /// Target.flags: TGT_SIGHT = a sighting probe (the trust book says this upstream is due): `probe`
        /// encodes the listing call, and `end` answers SIGHT.
            TGT_SIGHT: u32 = 1;
        /// Target.flags: TGT_CALLER_OWNED = core set it because this attempt presents the caller's own
        /// credential (upstream credentials in passthrough, or an outbound binding in caller mode).
            TGT_CALLER_OWNED: u32 = 2;
            FWD_STREAM: u32 = 1;
        /// PlaneReq.flags: RQ_PROJECT = add PJ_* facts (each id at most once) and ONE document (a CONVERSATION,
        /// or a CONTENT of D_CONTENT_TYPE, never both) to the request answer (core sets it only when a hook on
        /// this route needs them). Round 10: RQ_RECOVERY = core originated this request
        /// to recover durable work (§12.24): `work` names it, identity is the restored principal, no client.
        /// Round 13: RQ_AFFINITY = this route's member set has `affinity` configured and core found no key in the
        /// configured `affinity.header_name` header: state W_STICKY with FORWARD if the protocol gives one.
            RQ_PROJECT: u32 = 1;
            RQ_RECOVERY: u32 = 2;
            RQ_AFFINITY: u32 = 4;
        /// OUTPUT-GATE: RQ_OUTPUT = the unit's frozen hook selection holds an output gate: keep the IR facts
        /// of what the upstream answers and state OUTPUT (see OUTPUT: per answer of a stream). Never set when no output
        /// gate is selected (that unit is today's path, byte for byte).
            RQ_OUTPUT: u32 = 8;
        /// SR5c (rides the PT2b plane fingerprint move): RQ_BODY_HELD = core lends this `request` call's body
        /// past the call. Inside the call the plane may hold it (`plane::hold_body`, plane host service
        /// SVC_HOLD_BODY) and keep reading the same memory with no copy until it drops the hold
        /// (SVC_RELEASE_BODY), which may be after `end`. Unset (or a refused hold): the body is borrowed for
        /// the call only, as always.
            RQ_BODY_HELD: u32 = 16;
        /// Plane host service 1 (`service_id(Plane, 1)`): HOLD the lent request body. blobs: `[0]` = the body
        /// as lent; OK answers one u64 handle (LE). REFUSED: core lends no such memory now.
            SVC_HOLD_BODY: u64 = 0x0006_0000_0001;
        /// Plane host service 2: RELEASE one hold. head: the handle (u64); blobs: `[0]` = the held body.
            SVC_RELEASE_BODY: u64 = 0x0006_0000_0002;
        /// RouteRec.flags: ROUTE_CATALOG = a member listing; core answers it with render(RENDER_CATALOG).
        /// Round 8: ROUTE_ADMIN = an admin verb. Core mounts it on the **admin router** (`admin_listen`) at
        /// `<this instance's admin mount>` + the path pattern, never on the data listener, behind the existing
        /// admin scope middleware (`required_scope(method, full path)`: read for GET/HEAD, write otherwise), and
        /// merges D_ADMIN_OPENAPI under the same mount into the admin document. A ROUTE_ADMIN route's caller class
        /// must be CALLER_HOLDER, an operator (DescribeInvalid otherwise); ROUTE_ADMIN with ROUTE_CATALOG is invalid.
        /// Round 10: ROUTE_LINE = this route takes the lines of the process's own stdin/stdout carrier (core's
        /// `serve_lines`, §12.23); methods exactly POST; never mounted on a listener. ROUTE_RECOVERY = core
        /// delivers durable-work polls here (§12.24); methods exactly GET, caller class CALLER_HOLDER, never
        /// mounted on a listener (no client can reach it). Neither combines with any other ROUTE_* bit.
        /// Round 13: ROUTE_UPGRADE = a message-transport upgrade route: methods exactly GET, served by the upgrade
        /// sequence of §12.27 (route, auth and `request` on the HTTP head; the plane's RESPOND(101) commits;
        /// the same session continues on the adopted stream). Combines with no other ROUTE_* bit.
        /// Plane 2.0: the ROUTE_* class bits (CATALOG 1, ADMIN 2, LINE 4, RECOVERY 8, UPGRADE 16; none = a
        /// data route; at most one) are the route vocabulary's and are re-exported here under these names.
        /// The route vocabulary this version of the plane contract uses (in the plane's fingerprint).
            USES_ROUTE: u64 = crate::vocab::route1::FP;
        /// The head, identity and conversation vocabularies it uses.
            USES_HEAD: u64 = crate::vocab::head1::FP;
            USES_IDENTITY: u64 = crate::vocab::identity1::FP;
            USES_CONVERSATION: u64 = crate::vocab::conversation1::FP;
        /// carriers: a protocol, never a plugin. DEFAULT = the route's configured carrier; a plane names
        /// its far-end protocol with the T_PROTOCOL word. 1.6.0: 1..=3 are retired from the plane contract
        /// (a plane stating them in UP_CARRIER, UP_NEW or CHANNEL is refused), never reused.
            CARRIER_DEFAULT: u32 = 0;
        /// 1.6 growth: the core datagram carrier (D8).
            CARRIER_DATAGRAM: u32 = 4;
        /// a child process core runs from the upstream's configured command (CHANNEL only).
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
        /// Round 7: signature check against core's root for the counterparty (§12.14 `TrustBook::verify`).
            TRUST_VERIFY: u32 = 3;
        /// TRUST_VERIFY verdicts (today's SIGNED_*, busbar-contract abi/host/service.rs:854-870, same numbers).
            SIGNED_VERIFIED: u32 = 0;
            SIGNED_NONE: u32 = 1;
            SIGNED_TOO_MANY: u32 = 2;
            SIGNED_MALFORMED_HEADER: u32 = 3;
            SIGNED_ALGORITHM: u32 = 4;
            SIGNED_CRITICAL: u32 = 5;
            SIGNED_MALFORMED_SIGNATURE: u32 = 6;
            SIGNED_NOT_BY_ROOT: u32 = 7;
            SIGNED_MALFORMED_ROOT: u32 = 8;
        /// trust verdicts (today's DISTRUST_*, busbar-contract abi/host/service.rs:747-759, same numbers).
            DISTRUST_NONE: u32 = 0;
            DISTRUST_UNKNOWN: u32 = 1;
            DISTRUST_UNSIGHTED: u32 = 2;
            DISTRUST_QUARANTINED: u32 = 3;
            DISTRUST_NOT_APPROVED: u32 = 4;
            DISTRUST_CHANGED: u32 = 5;
            DISTRUST_UNKNOWN_ITEM: u32 = 6;
        /// outbound credential intent. DEFAULT = whatever the target's configured outbound binding presents,
        /// decided by core (round 21: for a provider attempt `providers.<p>.auth` or its implicit binding,
        /// §12.18; for a configured upstream `upstreams.<name>.auth`, §12.1; neither configured = no
        /// credential; round 22: a binding whose style declared STYLE_CALLER presents the verified caller's
        /// own connection grant, §12.12, and with none held the exchange fails with piece(FROM_UPSTREAM,
        /// P_ERROR, REFUSAL code R_CONNECT_REQUIRED, the generic code of §4.1)); NONE = no credential (e.g. an
        /// unauthenticated discovery call). Round 22: 2 (round 21's OUTBOUND_CALLER) is retired, never reused;
        /// a plane stating it is FAULT BadRecords.
            OUTBOUND_DEFAULT: u32 = 0;
            OUTBOUND_NONE: u32 = 1;
        /// Round 18: MSG_ASK (EX_MSG on a CHANNEL exchange only; anywhere else FAULT): this message expects a
        /// reply from the counterparty (a JSON-RPC request). Core enters the attachment in the channel's ask
        /// line until the DEMUX with DX_FINAL for its slot; under CH_SERIAL it holds the message until the
        /// previous ask completes. Plane-only: transport MSG_* map 1:1 onto TEXT/BINARY/FIN, never ASK.
            MSG_TEXT: u32 = 1;
            MSG_BINARY: u32 = 2;
            MSG_FIN: u32 = 4;
            MSG_ASK: u32 = 8;
        /// 1.6 growth (media sessions): MSG_FLUSH (EX_MSG on a media stream of a rendezvous exchange only,
        /// alone, tail empty; anywhere else FAULT): discard what is queued and not yet sent on this stream.
        /// Core hands it to the transport as `emit(stream, E_FLUSH)` only toward an image that stated D_FLUSH.
            MSG_FLUSH: u32 = 16;
        /// 1.6 growth (media sessions): MSG_PACED (EX_MSG on a media stream of a rendezvous exchange only, with
        /// MSG_TEXT or MSG_BINARY, never MSG_ASK or MSG_FLUSH; anywhere else FAULT): this frame was produced
        /// ahead of its media clock, send it at its media time. Core hands it on as E_PACED beside E_BODY only
        /// toward an image that stated D_PACED. Without it a frame leaves at once.
            MSG_PACED: u32 = 32;
        /// 1.6 growth (media sessions): StreamKindRec.kind.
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
        // SDK rc.2 (money ruling): SRC_REPORTED 1, UR_UNREADABLE 1, UR_TRUNCATED 2, UNIT_COUNT 1, UNIT_BYTES 3,
        // UNIT_MILLISECONDS 4, UNIT_CHARACTERS 5 and UC_PRICE_OPTIONAL 1 left with the plane's money records: a
        // ledger row has no source, scale or unit (`records::ledger`).
        /// 0x100 (round 3's kind code CONNECT_REQUIRED) is retired: it is the generic R_CONNECT_REQUIRED now.
        /// describe fact bits: FB_PROBES = core may call `probe` per member (today's TAIL_PROBES).
            FB_PROBES: u64 = 1;
        /// Fact bit 3 was FB_RESOURCE_ADMISSION: retired (plane 1.0). It restated "some route's scope is
        /// selected", which the route record says itself. INTERFACE-MOVE row 1-I: fact bits 1 (FB_ATTEMPT_USAGE) and
        /// 2 (FB_PREPARED_ESTIMATES) are retired with the selected-session words (RETIRED_VALUES); the loader
        /// refuses an image declaring either.
            FB_RETIRED: u64 = 1 << 3;
        /// The image serves `channel`: the pure preparation of one admitted selected command channel on a
        /// live session (answer: the channel's upstream exchange records, never a TOKEN). Requires `channel`
        /// in D_METHODS and a route with SCOPE_SELECTED; else DescribeInvalid. Specified as it stands.
            FB_CHANNEL_OPEN: u64 = 1 << 4;
        /// The plane's members' breaker cells refuse on a TRIP and nothing less: a transient failure below the
        /// trip threshold never benches a member (an upstream `Retry-After` is still honoured), on every cell of
        /// the seat, pooled or not. Unstated, a sub-threshold failure arms a short cooldown (the walk prefers a
        /// sibling for a while). A plane whose targets are mostly single registrations states it.
            FB_TRIP_ONLY: u64 = 1 << 5;
            RESOURCE_INVENTORY: u32 = 1;
            RESOURCE_SELECT: u32 = 2;
        /// wants (core reads them to choose candidates; plane-local keys, never forwarded to another kind)
        /// Round 10: W_UPSTREAM (FACT_TEXT = a configured upstream name the plane saw in `Target.upstream`):
        /// core's walk tries only that member and never reroutes; RETRY/HARD then yield P_EXHAUSTED (a
        /// recovery poll must reach the member that holds the paid work, §12.24).
        /// W_STREAM (FACT, 1 = yes): the client asked for a streamed answer; core holds the far leg as a stream.
            W_STREAM: u32 = 0x101;
        /// 0x102 was W_CAPABILITY and 0x105 W_AFFINITY (PT2b F12): retired, never reused. A capacity a member must
        /// carry is a W_NEEDS; the sticky-routing key is W_STICKY 0x108.
        /// 0x100: retired, never reused (the requested member is W_MEMBER 0x106; the old name is in RETIRED_VALUES).
        /// 0x103 was W_MAX_TOKENS: retired (nothing read it). A request cap is a projection field the plane states under
        /// its own name (`PROJECT_FIELD`); the number is never reused and core reads no want of it.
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
            W_UPSTREAM: u32 = 0x104;
        /// protocol facts. 0x201..=0x205 and 0x20A (round 2's token counts and F_REQUESTS) are retired: usage is
        /// USAGE records now. F_PROBE_OK: `end` of a probe session, 1 = the member answered correctly.
        /// F_NAMED_UNIT (FACT_TEXT): the name of the unit of work the request asks the far end to run, in the
        /// protocol's own vocabulary (a callable's name, an operation's name); core reads no word of it. The
        /// number 0x207 is unchanged; only its name changed.
        /// 0x200 (F_MEMBER) and 0x206 (F_TASK_ID) are retired (PT2b F12, RETIRED_VALUES), never
        /// reused: a fact only one plane means (its task id, its member word) is a key that plane declares
        /// (D_FACT_KEY, 0x300..=0x3FF) under its own name; core reads no word of it.
        /// 0x208 (F_UPSTREAM_REQUEST_ID) and 0x209 (F_UPSTREAM_STATUS) are retired the same way (PT2b F12, PM
        /// ruling): core read neither; what a plane learns of the far end is a key it declares.
            F_NAMED_UNIT: u32 = 0x207;
            F_PROBE_OK: u32 = 0x20B;
        /// STREAMS-P3 s2.9: the session bridges two protocols. FACT_TEXT, both in one answer, each one of the
        /// stating image's D_PROVIDER_PROTOCOL words: F_TRANSLATION_FROM = the caller's protocol, F_TRANSLATION_TO = the far
        /// leg's. Any answer of a session may state them; core counts `busbar_translations_total{from,to}` once
        /// per session, only when from != to. One without the other, or a word the image did not declare, is
        /// the plane's breach (the session is dropped, no label is taken from the text).
            F_TRANSLATION_FROM: u32 = 0x20C;
            F_TRANSLATION_TO: u32 = 0x20D;
        /// ATTEMPT verdicts (today's VERDICT_OK/RETRY/HARD numbers, busbar-contract abi/plane/mod.rs:638-642,
        /// plus two). OK = the attempt succeeded: core commits the client response the plane writes. RETRY =
        /// this member failed this request; another may serve it. HARD = this member is down (breaker input
        /// with `class`). RELAY = the caller's own failure (e.g. a passthrough 401/403 or a client error):
        /// no retry, the plane's to-client records in the same answer are the response. DECLINE (`upstream`
        /// answer only) = this plane will not send to this member at all (e.g. no binding the plane speaks);
        /// core moves on without dialling. An answer with RETRY, HARD or DECLINE carries no to-client record
        /// (else FAULT); a `piece(FROM_UPSTREAM)` answer with no ATTEMPT is ATT_OK.
            ATT_OK: u32 = 1;
            ATT_RETRY: u32 = 2;
            ATT_HARD: u32 = 3;
            ATT_RELAY: u32 = 4;
            ATT_DECLINE: u32 = 5;
        /// Failure classes (facts; core maps them, §12.3): CONTEXT_LENGTH is not the member's fault: it never
        /// benches and the walk continues (core reads no size from it; the plane raises a W_NEEDS); BILLING
        /// and AUTH mark the member hard-down with that reason only when the attempt presented the OPERATOR's
        /// credential: core reads every verdict through the breaker table's credential-owner column
        /// (`busbar-kernel-breaker` `classify::owned_fault`), so on an attempt that presented the caller's own
        /// credential (a caller-mode or Caller-source binding, `CredentialOwner::Caller`) AUTH and BILLING are the
        /// caller's failure and never bench a member every caller shares; RATE_LIMIT and OVERLOADED use
        /// retry_after_s; CLIENT is never retried.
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
        /// AUDIT verdicts (today's AUDIT_* numbers, abi/plane/mod.rs:674-678).
            AUDIT_APPLIED: u32 = 1;
            AUDIT_REJECTED: u32 = 2;
            AUDIT_DEGRADED: u32 = 3;
        /// Round 10: WORK ops and work states (today's WORK_LIVE/WORK_SETTLED, busbar-contract
        /// abi/host/service.rs:613-615, same numbers).
            WORK_OPEN: u32 = 1;
            WORK_FIND: u32 = 2;
            WORK_SETTLE: u32 = 3;
            WORK_LIVE: u32 = 1;
            WORK_SETTLED: u32 = 2;
        /// The longest run lifetime a WORK_OPEN may state (WK_LIFETIME): 30 days, core's maximum.
            RUN_LIFETIME_MAX_S: u32 = 2_592_000;
        /// Round 16: JudgeRec.flags (busbar-contract abi/host/service.rs:500-504 DEST_RESOLVE/DEST_REFUSE_PRIVATE,
        /// same bits) and JudgeAns.verdict (service.rs:507-523 DEST_*, same numbers; a future verdict is a new
        /// number, never a reuse, and a plane renders an unknown one as a refusal).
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
            /// PUSH-CORE: a queued PUSH that stated PUSH_REF has left core's queue. Arg: U32Rec(one PUSH_DELIVERED..PUSH_EXPIRED), then
            /// TEXT(the PUSH_REF). The plane answers nothing; a plane that does not take it is never asked again for
            /// that delivery (the outcome is audited by core either way).
            ADMIN_PUSH_OUTCOME: u32 = 5;
            /// ADMIN_PUSH_OUTCOME outcomes. DELIVERED: a 2xx. REFUSED: the receiver answered a non-retryable status
            /// or the destination was refused; never retried. FAILED: the last allowed attempt failed. EXPIRED: the
            /// push's ttl passed before it was delivered. A future outcome is a new number, never a reuse.
            PUSH_DELIVERED: u32 = 1;
            PUSH_REFUSED: u32 = 2;
            PUSH_FAILED: u32 = 3;
            PUSH_EXPIRED: u32 = 4;
            /// DATA-PUSH-HELD-TARGET: PushTargetRec.flags (0 = SET), and the FROM_CORE flag carrying PUSH_TARGET and
            /// PUSH answer records (PushAns), in intent order. A held push's delivery outcome is counted by core, never
            /// handed back per delivery.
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
        /// 1.6 growth, RouteCallerRec.class (D6): HOLDER = a verified credential holder (core-issued
        /// credentials included); ANYONE = verified when a credential is presented, else the anonymous
        /// principal; SIGNED = a signed sender, served only once core config binds the route to auth
        /// instances, and verified by core before the plane sees a byte. ANYONE: a presented credential that fails is refused.
            CALLER_HOLDER: u32 = 1;
            CALLER_ANYONE: u32 = 2;
            CALLER_SIGNED: u32 = 3;
        /// 1.6.0: PUBLIC = the route reads no credential; a presented one is ignored, never verified
        /// (only on a route that judges no scope and moves no money).
            CALLER_PUBLIC: u32 = 4;
        /// 1.6 growth (media sessions), RouteMediaRec.flags: MS_REMOTE = the route's session may state RV_REMOTE
        /// for the datagram leg that mirrors its accepted offer; MS_MIRROR_ONLY = its datagram legs open by
        /// `mirror` only.
            MS_REMOTE: u32 = 1;
            MS_MIRROR_ONLY: u32 = 2;
        /// 1.6 growth, IssueRec.flags, the record bound and the FROM_CORE flag carrying I_ISSUED*.
            ISSUE_ONCE: u32 = 1;
            MAX_ISSUED_RECORD: u64 = 65_536;
            P_ISSUED: u32 = 0x400_0000;
        /// The FROM_CORE flag carrying the member-set health answers (MEMBER_SET_HEALTH_ANS), in intent order.
            P_SET: u32 = 0x800_0000;
        /// 1.6 growth, the one generic "core ends a held unit with a reason" signal (SESSION-BUDGET-CUT,
        /// SESSION-DRAIN), FROM_CORE, exchange 0, sent only to an image that stated D_ENDING and only on a live
        /// session (a SESSION or STREAM unit) core is about to end by its own decision. bytes = one EndingRec
        /// (reason = END_*). The plane answers its last to-client records in the client's protocol (a closing
        /// message, an error event, a goodbye; RESPOND..END when no response has begun), with any of FACT*,
        /// USAGE*, METRIC*, AUDIT*; no intent, no upstream record, no FORWARD. Core writes them, then ends the
        /// unit as the reason says (budget: refused R_BUDGET; draining: CR_DRAIN; revoked: CR_REVOKED;
        /// deadline: CR_TIMEOUT; policy blocked: refused at the rejecting output gate's status, the
        /// rejected to-client records discarded and a held carrier or media bridge closed); nothing else is
        /// called on the session but `end` or its cancel. Sent at most once per session. A REFUSED/FAILED
        /// answer, or none, ends the unit the same way, with no last message.
            P_ENDING: u32 = 0x1000_0000;
        /// 1.6 growth, the low-balance notice, FROM_CORE, exchange 0, sent only to an image that stated
        /// D_ENDING, on a live session whose budget limit crossed its warn threshold (`warn_at_percent` of
        /// the limit remaining), once per crossing. bytes = one LowBalanceRec. The plane answers a notice in
        /// the client's protocol where the protocol has a place for one, or nothing; the unit goes on.
            P_LOW_BALANCE: u32 = 0x2000_0000;
            /// One CREDENTIAL_ANS per CREDENTIAL in the plane answer, delivered in order on exchange zero.
            P_CREDENTIAL: u32 = 0x4000_0000;
        /// EndingRec.reason: why core ends the held unit (one per core cause; numbers never reused).
            END_BUDGET_EXHAUSTED: u32 = 1;
            END_DRAINING: u32 = 2;
            END_REVOKED: u32 = 3;
            END_DEADLINE: u32 = 4;
        /// OUTPUT-GATE-SESSIONS: an output gate refused what the session stated it hands the client (a
        /// reject, a failed or timed-out gate: fail closed). The plane's last records pass the same gates.
            END_POLICY_BLOCKED: u32 = 5;
        /// 1.6 growth, KeyDeclRec.flags: FK_TEXT = the value is FACT_TEXT (else FACT); FK_LABEL = core may
        /// copy the fact, opaque, into audit, usage and export attributes under its declared name.
            FK_TEXT: u32 = 1;
            FK_LABEL: u32 = 2;
        /// 1.6 growth, KeyDeclRec.flags, RECORD ATTRIBUTES: a fact core fills on each unit's record (GET /records
        /// `attributes`, and the `/kinds` row's `record_attributes`) under the declared name, from what it seals for
        /// every unit; the plane never states it. FK_CORE_SERVED = the member that served the unit (the subject of
        /// its served lane); FK_CORE_NAMED = the member of the route's walk kind the request named, as admitted
        /// (W_MEMBER). Each with FK_TEXT, without FK_LABEL, at most once per plane.
            FK_CORE_SERVED: u32 = 4;
            FK_CORE_NAMED: u32 = 8;
            FACT_KEY_FIRST: u32 = 0x300;
            FACT_KEY_LAST: u32 = 0x3FF;
        /// 1.6 growth, wants. W_MEMBER (FACT_TEXT): the member of the route's walk kind the request names.
        /// W_NEEDS (FACT_TEXT `<want-key>=<decimal u64>`, repeatable): the member must carry the tag
        /// `capacity.<want-key>` at or above the value; with FORWARD the first need; with an ATTEMPT that
        /// continues the walk (ATT_RETRY or ATT_HARD, whatever its class) the raised need for later members. W_STICKY (FACT_TEXT ≤ 256 bytes): the
        /// sticky-routing key, stated only with RQ_AFFINITY.
            W_MEMBER: u32 = 0x106;
            W_NEEDS: u32 = 0x107;
            W_STICKY: u32 = 0x108;
        /// 1.6 growth, wants. W_SIGHT (FACT 1), stated with FORWARD and W_UPSTREAM on a ROUTE_ADMIN route the
        /// operator chain admitted: the operator's own SIGHTING FETCH of that one member (a connect verb: the
        /// plane's listing request, as `probe` encodes it under TGT_SIGHT), never a forwarded request. Core walks
        /// only the named member with Target.flags TGT_SIGHT, so Verify judges it as it judges a sighting probe: a
        /// counterparty the trust book holds but has not approved is reached, one no record names is not. Every
        /// exchange of it is one plain request and reply on the HTTP carrier (no message transport, no message), or it is
        /// never sent; it opens no unit and bills no one. Stated in
        /// any other session (a caller's request, a host-bound child) the walk reaches no member and the session
        /// is refused R_NOT_TRUSTED. An operator FORWARD without it is verified as every walk is: it is no sighting.
            W_SIGHT: u32 = 0x109;
        /// 1.6 growth, failure classes: RETRY_ELSEWHERE = this member cannot serve this request and another
        /// may (with W_NEEDS when the plane knows what it needs); MEMBER_DOWN = the member is unusable for every
        /// request until its breaker recovers.
            FC_RETRY_ELSEWHERE: u32 = 11;
            FC_MEMBER_DOWN: u32 = 12;
        }
        // UP_* 0x0107..=0x0109 were round 1's upstream head records. 1.6.0 retires the items the growth
        // replaced (D9): the old catalogue entry 0x0115; the ticket-mint intent 0x011D, 0x011E and its nested 0x0126,
        // 0x0127, 0x014F, 0x0150; the caller-connect intent 0x0121, 0x0122 and its nested 0x0128, 0x0129;
        // the old forward facts 0x016E, 0x016F, 0x0172; the old protocol word 0x0181; the outbound
        // presentation rows 0x0186..=0x018D; the route credential header 0x018E; the route challenge
        // 0x019B. INTERFACE-MOVE row 8: the host-signing intent 0x011F, its answer 0x0120 and their nested
        // 0x012A, 0x012B (no production signer was ever wired). Never reused; one seen in a describe or an
        // answer is refused. INTERFACE-MOVE row 2: the usage-observation custody intents and answers
        // 0x013B..=0x0145 (replaced by RUN_USAGE). INTERFACE-MOVE row 1-I: the selected-session words
        // SELECTED_RESOURCE 0x0160, PREPARED_ESTIMATES 0x0161, PREPARED_ESTIMATE 0x0162, ATTEMPT_USAGE 0x0163,
        // ATTEMPT_USAGE_END 0x0164 and D_ATTEMPT_CLASS 0x0198 (no plugin stated them; REVIEW M9 deleted core's
        // readers; the host refuses them where they stand). SDK rc.2 (money ruling): the plane's money
        // words USAGE 0x0118, USAGE_UNREAD 0x0202, EXPECT 0x013A, D_USAGE_CLASS 0x0183 and D_UNIT_SUM 0x01C8 left the
        // plane for the generic ledger (`records::tag::LEDGER`, `LEDGER_UNREAD`, `D_LEDGER`, `D_LEDGER_SUM`); core fills
        // a hook's expected units from the operator's config. Never reused.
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
        // Plane revision 2 (ABI-CHANGE-FLOW 2 A-C; the first routine ADDED item after the interface move, 2A-sec
        // ruling on UP_ORIGIN_PATH): hashed into ADDITIONS_FP, never FP, so images built at revision 1 keep loading
        // and never state it.
        added {
            tags {
                /// Plane revision 2, call record: an empty record standing RIGHT AFTER an exchange's H_PATH (in the
                /// `upstream`/`probe` answer's exchange 0 or after an UP_NEW), at most once per exchange: that path is
                /// ORIGIN-RELATIVE. Core resolves it against the member's own origin (its configured url's scheme
                /// and authority), never under the member's url: a `2024-11-05` HTTP+SSE server's `endpoint` event
                /// names `/messages?sessionId=X` on the endpoint's origin. The path must be one
                /// `plane::origin_path_ok` accepts (path-absolute: no scheme, no authority, no `//`, no `.`/`..`
                /// segment spelled or percent-encoded, no `..` anywhere, no encoded `/` or `\`, no `\`, no `#`,
                /// printable ASCII only); any other path with it, the record anywhere else, twice, or with a body,
                /// is FAULT BadRecords. The member's credential is presented exactly as for its own url: the dial
                /// never leaves the member's origin. Absent = the path joins under the member's url, as always.
                UP_ORIGIN_PATH = 0x0205, since = 2, absent = not_stated;
            }
            // Plane revision 3 (2A-sec ruling on W_PROVIDER 25 Nov, PT1 item 35; NEXT-INTERFACE-OWED row
            // W_PROVIDER): a routine ADDED want, hashed into ADDITIONS_FP, never FP.
            consts {
                /// Plane revision 3, a want (FACT_TEXT): the configured provider the request names (the provider
                /// word an ad-hoc route names, its first path segment), a MEMBER-SELECTION CONSTRAINT on the walk.
                /// Core walks only the members whose configured provider (their `providers:` entry; a registration
                /// is its own) is exactly this text, on every pick, retry and fallback, and shows the hooks only
                /// those; when no member of the walk's member set is served by it the request is refused before
                /// any member is picked or dialled (`R_NOT_FOUND`, which the plane renders in its own words),
                /// audited once (`provider_unserved`). Stated after a FORWARD, at most once, as text; beside an
                /// RV_ACCEPT, twice, as a FACT number, or from an image built below revision 3 it is FAULT
                /// BadRecords. Absent = no constraint: the walk is the one it always was.
                W_PROVIDER: u32 = 0x10A, since = 3;
                /// Plane revision 4 (H-OUTBOUND-AUTHZ, PM ABI ruling: additive), a protocol fact (FACT_TEXT,
                /// 1..=MEMBER_REFUSAL_MAX bytes): the member's `Bearer` challenge, stated in a
                /// `piece(FROM_UPSTREAM)` answer beside ATTEMPT(…, FC_AUTH) on a member 401/403, at most once. Repeated
                /// `WWW-Authenticate` headers are joined and the `Bearer` challenge chosen; a challenge longer than
                /// MEMBER_REFUSAL_MAX is never stated, and its `error_description` is never logged. Core reads it only
                /// for a member whose binding declared STYLE_CALLER | STYLE_CHALLENGE (§12.12 C1-C6: the caller is
                /// sent to connect with the challenge); for any other binding it is ignored (C6). Beside any other
                /// class, as a FACT number, twice, longer than the bound, in any other answer, or from an image built
                /// below revision 4 it is FAULT BadRecords.
                F_MEMBER_REFUSAL: u32 = 0x20E, since = 4;

                /// Plane revision 4 (F2 §C.1, Owner-Ruling ABI-CHANGE-IS-ROUTINE), a ChanRec.flags bit: this
                /// attachment is a HOLD. A hold keeps the held request of a CARRIER_DEFAULT channel open while it
                /// lives; it takes no slot, never greets, never writes (an EX_MSG on its exchange is FAULT
                /// BadRecords) and is never delivered a slot's message: what the member says on that stream goes
                /// through `demux` as on any channel (DX_BROADCAST to the DETACHed listeners). It is a per-attachment
                /// role, never part of the channel's identity: a hold joins a participant channel of the same key and
                /// the reverse, and takes the channel's CH_SERIAL as it is. In a CH_WATCH CHANNEL's tail the key may be
                /// followed by one nested FACT_TEXT(W_UPSTREAM, name), the configured upstream of this plane instance
                /// the hold watches (absent = the current target's), then the head (H_METHOD, H_PATH, PAIR*) and
                /// UP_BODY* (the held request's body, at most CH_BODY_MAX bytes in all). A key `<tag>\n#…` (a line feed
                /// followed by `#`) is a resource hold, counted against `max_resource_holds`; any other key is the
                /// member's line hold, counted against `max_watch_lines`. Core answers piece(FROM_CORE, exchange,
                /// P_CHANNEL, CH_ATTACH{slot 0, greet 0}) once the channel's generation heard its first message (at once when
                /// the joined generation already did), or P_ERROR when it cannot open, is refused a budget, or hears
                /// nothing within its open time; the session is never blocked waiting for it. A graceful end of the
                /// stream while holds remain is reopened by core; only a failed reopen gives every hold P_ERROR.
                /// CH_WATCH on CARRIER_STDIO, W_UPSTREAM or UP_BODY without it, a body over
                /// CH_BODY_MAX, or any of it from an image built below revision 4 is FAULT BadRecords.
                CH_WATCH: u32 = 4, since = 4;

                /// Plane revision 4 (F4 asks on output-gated routes; owner ruling R6.15 (ii), 1 Dec 21:10 PST: one additive
                /// word), a protocol fact (FACT number): the client output of this `piece` answer (FROM_UPSTREAM, or the
                /// FROM_CORE answer, e.g. P_COMMITTED, that writes an ask once its record exists) is an ask the caller
                /// must answer before the far end goes on (a sampling or elicitation request the far end sent,
                /// relayed under RQ_OUTPUT). 1 = an ask is pending; 0 = none is, the same as
                /// absent. Core reads it only on an output-gated unit: while the unit's latest piece answer states 1, its
                /// held output window is due at once (screened and handed on, the same as a full window) instead of
                /// being held to full or END; the next piece answer of that unit without it (or with 0) clears it, and
                /// the window is held as before. On any other unit it changes nothing. Stated beside the answer's
                /// to-client records, at most once. As FACT_TEXT, with any other value, twice, with no to-client
                /// record, in any other answer, or from an image built below revision 4 it is FAULT BadRecords. Absent
                /// = the window is held exactly as at revision 3.
                F_ASK_PENDING: u32 = 0x20F, since = 4;
            }
        }
        /// Start one request. Answer (after the shim's TOKEN) is one of: RESPOND+PAIR*+(BODY*|MSG*)+(TRAILERS+PAIR*)?+END
        /// (answered locally); FORWARD + wants (core picks candidates, then calls `upstream`), with at most ONE
        /// WORK_OPEN beside it (held with the writes and made at the one admission on that walk, its P_WORK
        /// answered before any upstream; any other intent, or a second WORK_OPEN, beside it = FAULT); intents alone
        /// (LOOKUP*, ENTITLE*, JUDGE*, COMMIT*, TRUST*, WORK*, CHANNEL*, RENDEZVOUS: core resolves them and calls `piece(FROM_CORE)`
        /// before anything else, e.g. a protocol session, a task lookup, list filtering, a signalling door). With
        /// RQ_PROJECT it also carries PJ_* facts and one CONVERSATION. With FORWARD it may carry EXPECT* (this
        /// request's expected usage per class, for candidate cost recipes). Any answer may add FACT*,
        /// USAGE*, USAGE_UNREAD, RUN_USAGE, METRIC*, AUDIT*, STORE*, DELETE*, COMMIT*, SIGHT*, PUSH*, WAKE_AT, DETACH, SIGNAL*, EMIT*. Err = no
        /// session (REFUSED/FAILED, no TOKEN; the proxy returns no handle, §10.4). Round 10, a ROUTE_LINE request
        /// (`req.carrier` != 0): body = one line without its terminator; the to-client BODY bytes are written
        /// as one line (core adds `\n`), an empty body writes nothing (a notification, or a line answered only
        /// by EMIT), and the status is not written (the plane states errors in its own protocol).
        sync open fn request(&self, h: &Host, req: &PlaneReq<'_>, body: Bytes<'_>, out: &mut Out<'_>) -> Result<Session, Fail>;
        /// Encode upstream exchange 0 for one attempt. Called once per attempt (core retries and reroutes).
        /// Answer: UP_CARRIER?, H_METHOD, H_PATH, UP_SCOPE?, PAIR*, UP_BODY. Core adds the host (the URL's
        /// authority with the scheme-default port elided, today's transport-http `client_defaults` rule), the
        /// carrier transport's own default lines each the head lacks (round 22: `TransportPort::defaults`, §8.7
        /// `offer`), then the credential (per UP_CARRIER.outbound, from the binding core resolved; the auth
        /// `outbound` call sees and may sign the complete head), and hands the head to the carrier's transport
        /// with core-written H_BUDGET_NS? and H_BODY_LEN? (§3). Or ATTEMPT(ATT_DECLINE, class) alone: this
        /// member is not one the plane will send to; core's walk moves to the next member without dialling.
        sync fn upstream(&self, h: &Host, s: &mut Session, target: &Target<'_>, out: &mut Out<'_>) -> Result<(), Fail>;
        /// Bytes or core events for exchange `exchange` (0 for the client side and most FROM_CORE).
        /// Answer: to the client RESPOND/PAIR*/BODY*/MSG*/TRAILERS/END; upstream UP_BODY*/UP_MSG*/UP_END/UP_CUT; EX_MSG*;
        /// UP_NEW; CHANNEL; CH_READY; RENDEZVOUS; the intents (WORK* and, round 16, JUDGE* included); round 18: FORWARD + wants
        /// (+ EXPECT*), FROM_CORE only, once (the deferred-FORWARD rule below); STORE*, DELETE*, COMMIT*, SIGHT*, PUSH*, WAKE_AT,
        /// FACT*, USAGE*, METRIC*, AUDIT*, DETACH, SIGNAL*, EMIT*, FINISH. Core applies STORE/DELETE/COMMIT in answer order
        /// before its next call on this session; STORE and DELETE are single-key and independent, COMMIT is atomic.
        /// **Attempt rule (exchange 0, before the client response has begun):** the plane classifies the
        /// upstream's head (and, when the class is in the body, the body up to P_END) and either writes the
        /// client response (ATT_OK implied, or ATT_RELAY) or answers ATTEMPT(ATT_RETRY | ATT_HARD, class,
        /// retry_after_s) with no to-client record; it may keep the failure in its session. Core then decides
        /// (§12.3): another attempt (`upstream` with attempt + 1) or `piece(FROM_CORE, 0, P_EXHAUSTED, REFUSAL)`.
        /// Nothing reaches the client until core has decided. After RESPOND, a failure is P_ERROR as before.
        /// **Round 18, deferred FORWARD (at most once per session):** a `piece(FROM_CORE)` answer on a session that
        /// has not forwarded and has not begun its client response may be FORWARD + W_* (FACT/FACT_TEXT) + EXPECT*,
        /// with any of FACT*, USAGE*, METRIC*, AUDIT*, STORE*, DELETE*, COMMIT*, EMIT*, at most ONE WORK_OPEN (as
        /// beside a `request` answer's FORWARD), and with no other intent and no to-client record: the route then follows what core resolved for the plane (a LOOKUP(LK_CALLER) hit naming
        /// the member entry that created a stored resource, a WORK_FIND target), e.g. a plane's native
        /// GET/DELETE/cancel of a stored resource and a create that names a previous stored resource
        /// (today's ROUTE_AUTHENTICATED + `authenticated_route`). Core proceeds exactly as after a FORWARD
        /// `request` answer (hooks, `rewrite`, candidates and pricing, `upstream`). A second FORWARD, FORWARD after
        /// RESPOND, FORWARD in a FROM_CLIENT or FROM_UPSTREAM answer, or FORWARD beside any other intent or a second
        /// WORK_OPEN = FAULT.
        /// **Deferred FORWARD after the response (held rendezvous, MEDIA-ANSWER-FIRST):** a session that holds an
        /// accepted rendezvous exchange (RENDEZVOUS RV_ACCEPT, still open) and has not forwarded may state its one
        /// deferred FORWARD in a `piece(FROM_CORE)` answer after its client response has ended. A second FORWARD;
        /// FORWARD beside an intent (a WORK_OPEN included) or a to-client record; FORWARD in a FROM_CLIENT or
        /// FROM_UPSTREAM answer;
        /// FORWARD after the response on a session that holds no accepted rendezvous exchange (never accepted, or
        /// already closed) = FAULT. Until a walk has admitted a member that exchange is inert: core delivers the
        /// plane only its core-written stream heads (P_HEAD + STREAM_KIND), drops (and counts) the caller's
        /// payloads, and any EX_MSG toward it = FAULT. An accept on a session that has not forwarded is admitted
        /// only if the unit's money passes now (else no media session, and the caller is answered R_BUDGET).
        /// With no FORWARD (or FINISH) within 15 s of the response's END, core ends the session (P_ENDING
        /// END_DEADLINE, bridges closed). The walk runs as after any FORWARD; one that serves no member (a
        /// hook's veto, no candidate, money or a member refused) ends the session in-session: bridges closed,
        /// P_ENDING with the reason once (answered with FACT*, USAGE*, METRIC*, AUDIT* only; a to-client record
        /// = FAULT), the unit settled by the walk's outcome; no P_EXHAUSTED, no REFUSAL rendering. Any to-client
        /// record after the response = FAULT.
        sync fn piece(&self, h: &Host, s: &mut Session, from: u32, exchange: u32, flags: u32, bytes: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail>;
        /// The request is over (normally, by FINISH, by DETACH ttl, or by a probe's response). Answer: final
        /// FACT*, USAGE*, USAGE_UNREAD, RUN_USAGE, AUDIT*, STORE*, DELETE*, PUSH*, EMIT*. The session is consumed. A session core drops without `end`
        /// (abort, timeout, shutdown) is dropped by `cancel` and produces no answer; round 11: core bills it by its own
        /// cancel rule over its own facts and the last cumulative USAGE the session already answered (§12.4).
        sync end fn end(&self, h: &Host, s: Session, out: &mut Out<'_>) -> Result<(), Fail>;
        /// Apply a hook's REWRITE (CONVERSATION JSON) to the request held in the session, in the client's
        /// protocol; the next `upstream` encodes the rewritten request. Called after `request`, before the first
        /// `upstream`. Answer: FACT* or nothing. REFUSED R_INVALID = does not fit; core keeps the original.
        /// Core calls it only with one JSON object whose every top-level key the plane stated as D_REWRITE_KEY.
        sync fn rewrite(&self, h: &Host, s: &mut Session, conversation: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, s, conversation, out); Err(crate::fail::Fail::unsupported()) }
        /// Sessionless rendering of a core decision in the client's protocol (derived from route, path and
        /// headers). RENDER_REFUSAL: arg = one REFUSAL (auth deny, budget, hook VERB_REJECT, no candidate).
        /// RENDER_CATALOG: arg = CAT_MEMBER* for a ROUTE_CATALOG route. Answer (round 9):
        /// RESPOND PAIR* BODY? (TRAILERS PAIR*)? END. A refusal in a trailers-status protocol answers RESPOND(200) + its PAIR*
        /// head, no BODY, then TRAILERS + its status pairs (today's
        /// refusal block); core sends it as one trailers-only HEADERS frame, exactly as for a session (TRAILERS).
        sync fn render(&self, h: &Host, req: &PlaneReq<'_>, what: u32, arg: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, req, what, arg, out); Err(crate::fail::Fail::unsupported()) }
        /// Cold. CATALOG: refresh catalog data (FETCH) into instance state. HYDRATE: arg = stored records the
        /// plane asked core to keep. TICK: every D_TICK_S (RECORD and FETCH allowed); answer PUSH* and (round 10)
        /// EMIT* only. CARRIER_END (round 10, §12.23): arg = U64Rec(carrier): that line carrier has ended (stdin
        /// EOF, a write failure, or shutdown), its line sessions are already ended or cancelled, and the plane
        /// drops its per-carrier state; called once per carrier, answer empty.
        async fn admin(&self, h: &'static Host, op: u32, arg: ChainBytes) -> Result<Reply, Fail> { let _ = (h, op, arg); Err(crate::fail::Fail::unsupported()) }
        /// Health probe of one member (FB_PROBES). Opens a session like `request`; answer (after TOKEN) as
        /// `upstream`: a minimal request in the target's protocol. Core sends it, feeds the response through
        /// `piece(FROM_UPSTREAM, 0, ..)`, then calls `end`, whose answer carries FACT(F_PROBE_OK) and USAGE*.
        /// With TGT_SIGHT the request is the listing call (it may use CHANNEL), and `end` answers SIGHT.
        /// Round 21: in a TGT_SIGHT session only, core follows a same-origin 301/302/303/307/308 on a GET
        /// exchange (≤ 3 hops, each judged by the guard); a cross-origin or fourth redirect reaches `piece` as the
        /// 3xx P_HEAD, unfollowed (§12.14). No other session's 3xx is ever followed.
        sync open fn probe(&self, h: &Host, target: &Target<'_>, out: &mut Out<'_>) -> Result<Session, Fail> { let _ = (h, target, out); Err(crate::fail::Fail::unsupported()) }
        /// Sessionless and pure: which attachment does this one inbound channel message (already framed by core
        /// per CH_FRAME_*) belong to? `key` is the channel key the plane chose. Answer: DEMUX, or nothing (= slot 0).
        /// Round 18: DEMUX may route by role instead of slot: DX_OUTSTANDING (the call now asking) or DX_BROADCAST
        /// (every session registered under a key), DemuxRec. Still pure: it reads key and message and names no session.
        sync fn demux(&self, h: &Host, key: Str<'_>, message: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, key, message, out); Err(crate::fail::Fail::unsupported()) }

        /// Pure, sessionless resource facts. INVENTORY reads this opened instance's immutable config;
        /// SELECT reads the exact frozen request. Host services are unavailable except output growth.
        /// Answer only RESOURCE_ENTRY* or RESOURCE_SELECTED* respectively. No Needs or intents.
        sync fn select_resources(&self, h: &Host, mode: u32, req: &PlaneReq<'_>, body: Bytes<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, mode, req, body, out); Err(crate::fail::Fail::unsupported()) }

        /// Pure preparation of one already admitted command registration after hooks. Exactly one CHANNEL
        /// and non-effectful FACT/FACT_TEXT records; no Needs, host services, TOKEN or other effects.
        /// The retained host admission, not Target or the returned CHANNEL, grants command authority.
        sync fn channel(&self, h: &Host, s: &mut Session, target: &Target<'_>, out: &mut Out<'_>) -> Result<(), Fail> { let _ = (h, s, target, out); Err(crate::fail::Fail::unsupported()) }

        extras {
            /// rc.2 HANDSHAKE ("a plugin is generic + kind"): the plane's own describe items, written through the
            /// generic `Describe` (which holds no kind item). A plane plugin writes
            /// `use busbar_plugin_sdk::plane::DescribeExt as _;` and calls them on its `Describe` as before.
            pub trait DescribeExt {
                /// Plane registration map (D_UPSTREAM_PATH): RFC 6901 pointer ending in an object-member `*`.
                /// Core strips its upstream fields from each registration before schema/check/open.
                fn upstream_path(&mut self, pointer: &'static str) -> &mut Self;
                /// Round 14: the config position where core writes its top-level `public_url` (D_PUBLIC_URL_PATH,
                /// a JSON string or `null`). D_SCHEMA states `{"type": ["string", "null"]}` there.
                fn public_url_path(&mut self, pointer: &'static str) -> &mut Self;
                /// Round 22: the config position where core writes the caller-connection upstream names
                /// (D_CALLER_UPSTREAMS_PATH). FB_UPSTREAM_BINDING_FACTS additionally accepts the object
                /// containing both caller and scoped token-exchange registration names at the same position.
                fn caller_upstreams_path(&mut self, pointer: &'static str) -> &mut Self;
                /// 1.6 growth: the config position where core writes the auth facts its configuration binds
                /// to this instance's routes (D_ROUTE_AUTH_PATH). D_SCHEMA states `{"type": "object"}` there.
                fn route_auth_path(&mut self, pointer: &'static str) -> &mut Self;
                /// This plane's default outbound binding for keyed provider entries of protocol `word`
                /// (D_PROTOCOL_AUTH, at most one per word): nested TEXT protocol word, TEXT style word, TEXT
                /// settings (one JSON object, <= 4096 bytes). Core binds it opaque.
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

            /// Whether `name` is one D_HEAD_READ body: `[a-z0-9-]{1,128}`, or the same ending in one `*` (a prefix,
            /// at least one byte before it).
            pub fn head_read_ok(name: &str) -> bool {
                let b = name.as_bytes();
                let stem = b.strip_suffix(b"*").unwrap_or(b);
                (1..=128).contains(&stem.len())
                    && stem
                        .iter()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
            }

            /// States one D_HEAD_READ item: a client head field this plane reads (see the tag).
            pub fn head_read(d: &mut crate::plugin::Describe<'_>, name: &str) {
                d.item(tag::D_HEAD_READ, name.as_bytes());
            }

            /// The plane revision that introduced W_PROVIDER (its `since`, the one ADDED constant): an image built
            /// below it cannot state the want (the loader judges it by the image's `Additions::revision`).
            pub const W_PROVIDER_SINCE: u32 = ADDED_CONST_SINCE[0];

            /// The plane revision that introduced F_MEMBER_REFUSAL (its `since`, the second ADDED constant): an
            /// image built below it cannot state the fact.
            pub const F_MEMBER_REFUSAL_SINCE: u32 = ADDED_CONST_SINCE[1];

            /// The longest F_MEMBER_REFUSAL text (1 KiB): a longer challenge is never stated.
            pub const MEMBER_REFUSAL_MAX: usize = 1024;

            /// The plane revision that introduced CH_WATCH (its `since`, the third ADDED constant): an image built
            /// below it cannot state a hold, its W_UPSTREAM or its body.
            pub const CH_WATCH_SINCE: u32 = ADDED_CONST_SINCE[2];

            /// The longest body a hold's held request carries (its UP_BODY* together): 64 KiB.
            pub const CH_BODY_MAX: usize = 65_536;

            /// The plane revision that introduced F_ASK_PENDING (its `since`, the fourth ADDED constant): an image
            /// built below it cannot state the fact.
            pub const F_ASK_PENDING_SINCE: u32 = ADDED_CONST_SINCE[3];

            /// Whether `target` is one ORIGIN-RELATIVE target (UP_ORIGIN_PATH, plane revision 2, as 2A-sec
            /// ruled): path-absolute (it begins with `/`), so it names no scheme and no authority;
            /// printable ASCII only (no space, control or non-ASCII byte); no `\` and no `#`; nowhere `//` or
            /// `..`; and in its path (before any `?`) no `.` or `..` segment (each `%2e` read as `.`) and no
            /// encoded `/` or `\` (`%2f`, `%5c`), in any letter case. The plane states only such a path with
            /// the flag; the loader and core refuse any other as a plane fault, and core resolves it against
            /// the member's own origin alone.
            pub fn origin_path_ok(target: &[u8]) -> bool {
                if target.first() != Some(&b'/')
                    || !target
                        .iter()
                        .all(|&b| (0x21..=0x7E).contains(&b) && b != b'\\' && b != b'#')
                    || target.windows(2).any(|w| w == b"//" || w == b"..")
                {
                    return false;
                }
                let path = match target.iter().position(|&b| b == b'?') {
                    Some(query) => &target[..query],
                    None => target,
                };
                let encoded_separator = path.windows(3).any(|w| {
                    w[0] == b'%'
                        && ((w[1] == b'2' && w[2].eq_ignore_ascii_case(&b'f'))
                            || (w[1] == b'5' && w[2].eq_ignore_ascii_case(&b'c')))
                });
                !encoded_separator && !path.split(|&b| b == b'/').any(dot_segment)
            }

            /// Whether `segment` is `.` or `..`, each dot spelled or percent-encoded (`%2e`, any case).
            fn dot_segment(segment: &[u8]) -> bool {
                let mut rest = segment;
                let mut dots = 0;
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

            /// The most D_REWRITE_KEY items one plane may state (see the tag).
            pub const REWRITE_KEYS_MAX: usize = 16;

            /// Whether `key` is one D_REWRITE_KEY body: `[A-Za-z][A-Za-z0-9_-]{0,63}`.
            pub fn rewrite_key_ok(key: &str) -> bool {
                let b = key.as_bytes();
                (1..=64).contains(&b.len())
                    && b[0].is_ascii_alphabetic()
                    && b
                        .iter()
                        .all(|c| c.is_ascii_alphanumeric() || *c == b'_' || *c == b'-')
            }

            /// States one D_REWRITE_KEY item: a top-level key of a hook's REWRITE this plane applies (see the
            /// tag).
            pub fn rewrite_key(d: &mut crate::plugin::Describe<'_>, key: &str) {
                d.item(tag::D_REWRITE_KEY, key.as_bytes());
            }

            /// States D_HELD_PUSH: this plane's sessions state PUSH_TARGET and the held PUSH (see the tag).
            pub fn held_push(d: &mut crate::plugin::Describe<'_>) {
                d.item(tag::D_HELD_PUSH, &[]);
            }

            /// SR5c: inside `request`, hold the lent body past the call with no copy (SVC_HOLD_BODY). Some
            /// only when core set RQ_BODY_HELD and answered the hold OK: the value reads the same memory core
            /// lent until it drops (SVC_RELEASE_BODY), from any thread, `end` or not. None: borrow and copy,
            /// as before. `bytes::Bytes::from_owner` takes it as is.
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

            /// The most D_PROTOCOL_CALLER_CARRIER items one protocol word may state (see the tag).
            pub const CALLER_CARRIERS_PER_PROTOCOL: usize = 4;

            /// The most bytes one WK_REF text holds (a run's work reference; §12.24): the one bound core reads
            /// WORK_FIND, WORK_SETTLE and RUN_USAGE with and a plane sizes its own reference check by.
            pub const WK_REF_MAX: usize = 128;

            /// States one D_PROTOCOL_CALLER_CARRIER item: protocol `word`'s callers may present their own upstream
            /// credential on head field `field` (`scheme`: the word its value starts with), in preference order (see
            /// the tag).
            pub fn protocol_caller_carrier(
                d: &mut crate::plugin::Describe<'_>,
                word: &str,
                field: &str,
                scheme: Option<&str>,
            ) {
                use crate::records::Writer as _;
                d.item_pod_nested(
                    tag::D_PROTOCOL_CALLER_CARRIER,
                    &crate::auth::CarrierRec {
                        place: crate::auth::CF_HEADER,
                        flags: 0,
                    },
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

            /// States one D_ROUTE_ISSUES item: the units of declared route `route` issue a credential (see the tag).
            pub fn route_issues(d: &mut crate::plugin::Describe<'_>, route: u32) {
                let mut body = [0u8; 8];
                body[..4].copy_from_slice(&route.to_le_bytes());
                d.item(tag::D_ROUTE_ISSUES, &body);
            }

            /// Optional, self-described config shape at D_CALLER_UPSTREAMS_PATH. An agreeing host
            /// that knows this bit writes caller_upstreams and token_exchange_upstreams arrays in
            /// one object. An agreeing host that ignores it writes the original caller-name array.
            /// Both use the same protected slot. The bit adds no stamp or wire-layout requirement.
            pub const FB_UPSTREAM_BINDING_FACTS: u64 = 1 << 6;

            pub use crate::vocab::route1::{
                CALLERS_DISTINCT, CALLERS_SHARED, MONEY_NONE, MONEY_UNIT, ROUTE_ADMIN, ROUTE_CATALOG,
                ROUTE_LINE, ROUTE_RECOVERY, ROUTE_UPGRADE, RouteAdmissionRec, RouteFault, RouteRec,
                SCOPE_NONE, SCOPE_SELECTED, SCOPE_WALK,
            };
            /// The host side of the plane kind: a typed face over busbar-ffi's `Instance` (IF §10.4).
            /// `live` points into the plugin image and is valid because `inst` holds the image (I13).
            #[cfg(feature = "host")]
            pub struct Proxy {
                /// Declared first so it drops first: `inst`'s `Drop` then holds the last `Arc` of the live instance
                /// and runs `close` under the entry guard as this instance's slot (C-CLOSE-LOG, 632805ee11).
                live: std::sync::Arc<crate::ffi::host::Instance<Marker>>,
                inst: std::sync::Arc<crate::host_side::driver::Instance>,
            }

            #[cfg(feature = "host")]
            impl Proxy {
                /// Bind. Done by the loader only, after admit; None when `inst` is not a plane instance.
                pub fn bind(inst: std::sync::Arc<crate::host_side::driver::Instance>) -> Option<Self> {
                    let live = inst.live::<Marker>()?;
                    Some(Proxy { inst, live })
                }

                pub fn instance(&self) -> &std::sync::Arc<crate::host_side::driver::Instance> {
                    &self.inst
                }

                pub fn request<'o>(
                    &self,
                    buf: &'o mut crate::host_side::out_bufs::HostOut,
                    req: &PlaneReq<'_>,
                    body: &[u8],
                ) -> Result<
                    (Option<SessionHandle>, crate::host_side::answer::Answer<'o>),
                    crate::fail::CallError,
                > {
                    use crate::types::Bytes;
                    let (session, answer) = crate::host_side::proxy::opener::<Marker>(
                        &self.inst,
                        crate::host_side::proxy::entry(M_REQUEST),
                        buf,
                        |lease| {
                            pack::request(crate::host_side::proxy::now(), req, Bytes::new(body), |call| {
                                self.live.open_session(slot::request, call, lease)
                            })
                        },
                    )?;
                    Ok((
                        session.map(|session| SessionHandle {
                            inst: std::sync::Arc::clone(&self.inst),
                            session,
                        }),
                        answer,
                    ))
                }

                pub fn render<'o>(
                    &self,
                    buf: &'o mut crate::host_side::out_bufs::HostOut,
                    req: &PlaneReq<'_>,
                    what: u32,
                    arg: &[u8],
                ) -> Result<crate::host_side::answer::Answer<'o>, crate::fail::CallError> {
                    use crate::types::Bytes;
                    crate::host_side::proxy::sync(&self.inst, crate::host_side::proxy::entry(M_RENDER), buf, |lease| {
                        pack::render(crate::host_side::proxy::now(), req, what, Bytes::new(arg), |call| {
                            self.live.call(slot::render, call, lease)
                        })
                    })
                }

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

                pub fn probe<'o>(
                    &self,
                    buf: &'o mut crate::host_side::out_bufs::HostOut,
                    target: &Target<'_>,
                ) -> Result<
                    (Option<SessionHandle>, crate::host_side::answer::Answer<'o>),
                    crate::fail::CallError,
                > {
                    let (session, answer) = crate::host_side::proxy::opener::<Marker>(
                        &self.inst,
                        crate::host_side::proxy::entry(M_PROBE),
                        buf,
                        |lease| {
                            pack::probe(crate::host_side::proxy::now(), target, |call| {
                                self.live.open_session(slot::probe, call, lease)
                            })
                        },
                    )?;
                    Ok((
                        session.map(|session| SessionHandle {
                            inst: std::sync::Arc::clone(&self.inst),
                            session,
                        }),
                        answer,
                    ))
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

                pub fn demux<'o>(
                    &self,
                    buf: &'o mut crate::host_side::out_bufs::HostOut,
                    key: &str,
                    message: &[u8],
                ) -> Result<crate::host_side::answer::Answer<'o>, crate::fail::CallError> {
                    use crate::types::{Bytes, Str};
                    crate::host_side::proxy::sync(&self.inst, crate::host_side::proxy::entry(M_DEMUX), buf, |lease| {
                        pack::demux(crate::host_side::proxy::now(), Str::new(key), Bytes::new(message), |call| {
                            self.live.call(slot::demux, call, lease)
                        })
                    })
                }

            }

            /// One live plane session as the host holds it (IF §10.4): `Send`, not `Sync` and not `Clone`; every
            /// method takes `&mut self`, and its `Drop` is the only cancel (busbar-ffi's `Session`), so a cancel cannot
            /// race a method and two entries on one token need two `&mut` borrows, which the borrow checker refuses (I6).
            #[cfg(feature = "host")]
            /// Field order is drop order: the session cancels while `inst` still holds its instance and slot.
            pub struct SessionHandle {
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

                pub fn upstream<'o>(
                    &mut self,
                    buf: &'o mut crate::host_side::out_bufs::HostOut,
                    target: &Target<'_>,
                ) -> Result<crate::host_side::answer::Answer<'o>, crate::fail::CallError> {
                    crate::host_side::proxy::sync(&self.inst, crate::host_side::proxy::entry(M_UPSTREAM), buf, |lease| {
                        pack::upstream(crate::host_side::proxy::now(), target, |call| {
                            self.session.call(slot::upstream, call, lease)
                        })
                    })
                }

                pub fn piece<'o>(
                    &mut self,
                    buf: &'o mut crate::host_side::out_bufs::HostOut,
                    from: u32,
                    exchange: u32,
                    flags: u32,
                    bytes: &[u8],
                ) -> Result<crate::host_side::answer::Answer<'o>, crate::fail::CallError> {
                    use crate::types::Bytes;
                    crate::host_side::proxy::sync(&self.inst, crate::host_side::proxy::entry(M_PIECE), buf, |lease| {
                        pack::piece(crate::host_side::proxy::now(), from, exchange, flags, Bytes::new(bytes), |call| {
                            self.session.call(slot::piece, call, lease)
                        })
                    })
                }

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

                /// The consuming method: the plugin removes the session whatever it answers, so `Drop` has nothing
                /// left to cancel.
                pub fn end<'o>(
                    self,
                    buf: &'o mut crate::host_side::out_bufs::HostOut,
                ) -> Result<crate::host_side::answer::Answer<'o>, crate::fail::CallError> {
                    let SessionHandle { inst, session } = self;
                    crate::host_side::proxy::sync(
                        &inst,
                        crate::host_side::proxy::entry(M_END),
                        buf,
                        |lease| pack::end(crate::host_side::proxy::now(), |call| session.end(slot::end, call, lease)),
                    )
                }

                pub fn rewrite<'o>(
                    &mut self,
                    buf: &'o mut crate::host_side::out_bufs::HostOut,
                    conversation: &[u8],
                ) -> Result<crate::host_side::answer::Answer<'o>, crate::fail::CallError> {
                    use crate::types::Bytes;
                    crate::host_side::proxy::sync(&self.inst, crate::host_side::proxy::entry(M_REWRITE), buf, |lease| {
                        pack::rewrite(crate::host_side::proxy::now(), Bytes::new(conversation), |call| {
                            self.session.call(slot::rewrite, call, lease)
                        })
                    })
                }

            }
        }
    }
}

/// The parts a `PlaneReq` puts in a call: its fields', in order (`kind!` lists them as `FIELD_PARTS`).
impl crate::call::Parts for plane::PlaneReq<'_> {
    const PARTS: &'static [crate::call::Part] = Self::FIELD_PARTS;
}

/// The parts a `Target` puts in a call: its fields', in order (`kind!` lists them as `FIELD_PARTS`).
impl crate::call::Parts for plane::Target<'_> {
    const PARTS: &'static [crate::call::Part] = Self::FIELD_PARTS;
}
