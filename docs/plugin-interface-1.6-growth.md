# Plugin interface 1.6 growth: names, numbers and shapes

Every interface item 1.6.0 added for the boundary extraction, with its number, shape and meaning. Core refuses a retired plane or hook record tag in a describe or an answer. Numbers lie inside their kind's range
(call records 0x0100..=0x017F / 0x0200..=0x3FFF; describe 0x0180..=0x01FF / 0x4000..=0x4FFF; FACT keys per kind).
The source of truth is `crates/busbar-plugin-abi/src/kinds/*.rs`; this page is the plugin author's map of it.

- Versions: every `*_MINOR` in `versions.rs` is 0; a kind's interface is identified by its fingerprint (FP),
  pinned in `ci/abi.pin`. A plugin is built against the FP of the engine that loads it.
- A tag on a kind's `RETIRED_TAGS` list is reserved for ever; the loader refuses a describe that states one
  (`DescribeInvalid`, `describe.retired`). A retired non-tag number goes on the kind's `RETIRED_VALUES` list.
- Write new plugins against the new names; the superseded names are listed so existing plugins can be read.

---

## Plane (kind 6)

### Describe items (new)
| Name | Num | Shape | Meaning |
|---|---|---|---|
| `D_ROOT_TERM` | 0x019E | TEXT `[a-z][a-z0-9_]{0,31}` | The ONE root config key this plane owns (D1). At most one per image (optional in 1.6.0). Core hands the whole `<term>:` block to the plane opaque. Terms: llm `pools`, mcp `tools`, a2a `agents`, decisions `decisions`, streaming `streams`. Two admitted images with one term = DescribeInvalid at registry add. |
| `D_ADOPTS_ROOT` | 0x019F | nested: `AR_FROM` TEXT, `AR_INTO` TEXT | A legacy 1.5.5 root key (dotted path, e.g. `models`, `limits.default_max_tokens`) that migrate moves to `<term>.<AR_INTO>` (dotted path inside the block). Repeatable, ≤ 32. Collision with an existing key in the block = migrate renames the existing one and reports (E16). |
| `AR_FROM` | 0x01A0 | TEXT ≤ 128 | nested in D_ADOPTS_ROOT only |
| `AR_INTO` | 0x01A1 | TEXT ≤ 128 | nested in D_ADOPTS_ROOT only |
| `D_ROUTE_CALLER` | 0x01A2 | Pod `RouteCallerRec { route: u32, class: u32 }`, no tail | The caller class of one D_ROUTE id (D6). class = `CALLER_HOLDER` 1 (a credential holder, verified by the route's bound auth instances or the core chain; includes core-issued credentials) / `CALLER_ANYONE` 2 (verified if a credential is presented, else the `anonymous` principal) / `CALLER_SIGNED` 3 (a signed sender: not served until `<term>.routes.<id>.auth_instances` binds it; core verifies before the plane sees a byte). At most one per route (absent = derived from the route's AUTH_* mask: PRINCIPAL/TICKET/OPERATOR→HOLDER, OPTIONAL/PUBLIC→ANYONE, SIGNED_INGRESS→SIGNED). ROUTE_ADMIN routes state HOLDER (core runs the admin chain because of ROUTE_ADMIN). |
| `D_WANT_KEY` | 0x01A3 | TEXT `[a-z][a-z0-9_.]{0,63}` | A capacity name this plane may state in `W_NEEDS` (e.g. llm `context_window`). Core compares it with the member's tag `capacity.<name>` (decimal). ≤ 32. |
| `D_FACT_KEY` | 0x01A4 | Pod `KeyDeclRec { key: u32, flags: u32 }` + TEXT name `[a-z][a-z0-9_.]{0,63}` | Declares a plane fact key in 0x300..=0x3FF with its text name. flags: `FK_TEXT` 1 (value is FACT_TEXT, else FACT u64), `FK_LABEL` 2 (core may copy it, opaque, into audit/usage/export attributes `attr.<name>`), `FK_CORE_SERVED` 4 and `FK_CORE_NAMED` 8 (a RECORD ATTRIBUTE: core fills it on each unit's record, `GET /records` `attributes` and the `logs` export record's `attributes` object, and lists it in the kind's `/kinds` `record_attributes`, from what it seals for every unit: the member that served the unit, the subject of its served lane, or the member of the route's walk kind the request named, as admitted; the plane never states it; with `FK_TEXT`, without `FK_LABEL`, at most one key per source). Replaces F_MODEL, F_TASK_ID, F_TOOL. ≤ 64. |
| `D_REFUSAL_ENVELOPE` | 0x01A5 | Pod `RouteHeaderRec { route, _r: 0 }`, no tail | Core renders EVERY refusal on this route (incl. pre-plane authn/authz/budget refusals) through the plane's `render(RENDER_REFUSAL)`; core adds the bound auth instance's challenge header itself. Absent = core's neutral envelope (no JSON-RPC or other protocol in core). ≤ 1 per route. |
| `D_PROJECT_KEY` | 0x01A6 | TEXT `[a-z][a-z0-9_.]{0,63}` | A request projection key the plane may state as `PROJECT_FIELD` (replaces the PJ_* chat keys). ≤ 64. |
| `D_CONTENT_TYPE` | 0x01A7 | TEXT `[a-z0-9][a-z0-9.+-]{0,63}` | The name of the content document this plane states as `CONTENT` and accepts in `rewrite` (replaces the generic CONVERSATION v1 schema). ≤ 1. |
| `D_LEGACY_CLASS` | 0x01A8 | nested: `LG_FROM` 0x01A9 TEXT `[A-Za-z0-9._-]{1,64}`, `LG_CLASS` 0x01AA TEXT (a D_USAGE_CLASS of this image) | (DESIGN-REVIEW E01-C4) A 1.5.5 column, rate-card field or API member name and the class it now is; migrate (E16) reads only this map. An `LG_FROM` of the form `<rate-card field>.<1.5.5 protocol word>` (RULING (c), pm/designs/UNITS-CACHE-WRITE.md) names the class 1.5.5 billed that field's tokens in on that protocol: migrate converts each lane's field by the row for the lane's 1.5.5 protocol (its provider's `protocol`), refuses a lane whose protocol has no row, and refuses an omitted, `null` or `0` field the plane gives a class but qualifies by no protocol. ≤ 64, LG_FROM unique. An unqualified 1.5.5 lane belongs to the one plane that declares any; two such planes refused at registry add (E17). |
| `D_GROUP_PATH` | 0x4003 | TEXT RFC 6901 pointer, `*`-final, no earlier `*` | (E01-C11) Where this plane's member groups sit; core applies its group settings (breaker, on_exhausted, affinity, gates, tier) there and holds no group key literal. ≤ 4, no duplicate or ancestor overlap. |
| `D_UNIT_SUM` | 0x01C8 | texts as one length byte + bytes each: the name `[a-z][a-z0-9_]{0,31}` (none of core's own limit words, once per image), then 1..=64 of this plane's D_USAGE_CLASS names, none twice | (GENERIC-UNITS) A name the plane gives to the count of some of its own usage classes together (e.g. a total of its token classes). A sum is a unit in the same list as the classes: the rate card, a limit and a budget name it as they name a class; core counts toward it exactly the named classes on this plane's lanes. It carries no permission and core reads no word of a name. ≤ 16, no flags; absent = no sum (`unit_sum::read`; loader `unit_sums`). |
| `D_ROUTE_SPAN` | 0x01AB | Pod `RouteHeaderRec { route, _r: 0 }` + TEXT name `[a-z][a-z0-9_]{0,31}` | (DESIGN-REFINE section 14, R26) The entry span core opens around an arrival on that route (`docs/observability.md:305-309`: the name is plane-stated data). Core builds one callsite per stated name at bind, with no field (the route pattern's placeholders are not the span's), and reads no word of it. ≤ 1 per route; the route must be a declared D_ROUTE; `forward` / `forward_once` (core's own spans) are DescribeInvalid. Absent: core's `forward` alone. Loader: `PlaneDescribe.route_spans` (field `describe.route_span`). |
| `D_ROUTE_AUTH_PATH` | 0x4004 | TEXT RFC 6901 pointer to a member | (PLUG-NEEDS-2 r24) The config position where core writes, before schema validation, `check` and `open`, the auth facts its configuration binds to this instance's routes: a JSON object, one member per route a credential is presented on (key = the decimal D_ROUTE id), its value the route's effective chain in order (`routes.<id>.auth_instances`, else the D_ROUTE_CRED_HEADER readers, else `auth.chain`; an admin route, an unbound signed route and a route no member judges have no member), each entry `{"instance": <name>, "carriers": [{"place": "header"|"query"|"cookie", "field": <name>, "scheme": <word>?, "proof": true?}], "challenge": <text>?}`: what the member's image states (D_CARRIER, then its D_CRED_HEADER names read whole; D_CHALLENGE exactly as stated, `{public_url}`/`{mount}` unwritten), core's `keys` member its configured key carriers (`authorization` as `Bearer`), `anonymous` none. Field names, scheme words and challenge text only: never a credential, secret or setting value. A plane describing itself to clients (e.g. an agent card's security schemes) states them from this, never from auth logic of its own. At most once; the operator may not write the position (a held different value refuses the open); a plane does not echo it in its settled settings. `--validate`'s plane-only dry run checks with it unwritten. Loader: accepted like D_PUBLIC_URL_PATH (`describe.route_auth_path`); written by `Described::write_core_values` from `InstanceSpec.route_auth`; core: `busbar_kernel::auth::route_auth_facts`, boot `min3_boot::route_auth`. SDK: `plane::DescribeExt::route_auth_path(pointer)` (rc.2: kind items moved out of the generic `Describe`). |
| `FB_UPSTREAM_BINDING_FACTS` | plane `D_FACTS` bit 6 | optional capability | At its existing protected `D_CALLER_UPSTREAMS_PATH`, an opting-in plane accepts an object with sorted string arrays `caller_upstreams` and `token_exchange_upstreams`. The latter names this plane instance’s own-mode registrations whose admitted outbound style is `oauth-token-exchange` with `STYLE_SCOPE`, for inline forms and named bindings alike. A host on the same core and plane ABI that predates this bit ignores it and writes its original caller-name array. A plane accepts both shapes and treats only the object as a source of token-exchange names. A host serving a plane that omits the bit continues to write the caller-name array. Stamp admission still requires an agreeing core and plane ABI. For example, SDK revision `aed47a23` uses core 3.0 and plane 2.0, and its matching host supplies an empty caller array. A plugin built with that SDK needs rebuilding for this branch’s core 2.0 and plane 1.0. |
| `D_RETAIN_MAX` | 0x01AC | Pod `U64Rec`, 1..=u64::MAX | (PS-8) How many records stored with the STORE flag `LK_RETAIN` (8; never with `LK_CHAIN`) core keeps for one instance of this plane, across every caller scope; a retained STORE past the bound deletes the oldest-written one's plain record in the same commit (kernel `plugin_records/retain.rs`). The plane states its documented number (plane-a2a: 4,096 finished tasks). ≤ 1. Absent: an `LK_RETAIN` STORE is P_STORE_FAILED. Loader: `PlaneDescribe.retain_max` (field `describe.retain_max`). |
| `D_ROUTE_CHARGES` | 0x01B3 | route id (u32 LE), then each name as one length byte + text | (DESIGN-REFINE MONEY-DECLARED-UNITS) The money units the route may charge: a subset of this image's D_USAGE_CLASS names (the per-request fee is one, so no new vocabulary). Valid only on a MONEY_UNIT route; ≤ 1 per route; every name declared, none twice (`vocab::route1::charges`, else DescribeInvalid `describe.route_charges`). Absent: the route charges every declared class (fails closed). Present with no name: a counted unit: grant, rate limits, in-flight and audit run; no price check, no budget refusal; its fee is refunded at its end and any count it reports is dropped as undeclared, so it settles at exactly nothing. Core reads only the route's record (`RouteRecord.charges`) and names no route, plane or class. Loader: `PlaneDescribe.route_charges`. |
| `D_MOUNT` | 0x01B4 | TEXT 2..=128: `/` then `/`-separated segments of `[A-Za-z0-9._~-]`, none empty, `.` or `..`, no trailing `/` | (D6) The plane's mount: the path below core's `public_url` at which the instance is one protected resource. Core binds every route of the instance to the RFC 8707 resource indicator `<public_url><mount>` unless the operator wrote the instance's audience, and writes it for `{mount}` in a bound auth instance's `D_CHALLENGE`. No `public_url`: a route that reads a caller's credential is not mounted (never served unbound). A route challenge (D_ROUTE_CHALLENGE) naming another resource refuses the instance. Core serves the resource's RFC 9728 protected-resource metadata document itself, public, at `/.well-known/oauth-protected-resource<mount>` (`resource` = the bound audience; `authorization_servers` = core's issuer where a credential route's chain names `keys`; `bearer_methods_supported` = `["header"]`), and a credential route whose plane states no challenge is answered 401 with `Bearer resource_metadata="<public_url>/.well-known/oauth-protected-resource<mount>"`: the plane states neither the document route nor a challenge (a plane route on that path stays the plane's). The same holds for an operator-written audience under `public_url`. ≤ 1. Absent: the plane states no resource. Loader: `PlaneDescribe.mount` (field `describe.mount`). |
| `D_HEAD_SPAN` | 0x01AD | nested: `HS_FIELD` 0x01AE TEXT `[a-z0-9-]{1,128}`, `HS_PREFIX`? 0x01AF TEXT 1..=128 bytes, `HS_SPAN`? 0x01B0 TEXT `[a-z][a-z0-9_]{0,31}`, `HS_ROUTE`+ 0x01B1 Pod `HeadRouteRec { route: u32, own: u32 }` | (OBS-HEADER-ENTRY) One head-field rule of the entry-span choice: the entry is chosen by head fields first, then the path (`docs/observability.md`, the request path's spans). Core reads the rules stated for an arrival's route in describe order; the first whose field the arrival carries (its first value starting with `HS_PREFIX`; absent = any value) decides: `HS_SPAN` (absent = no entry span), or where that route's `own` = 1 the route's own `D_ROUTE_SPAN`. No rule deciding, the route's `D_ROUTE_SPAN`. A rule's span records no field. Core reads no word of a field, prefix or name. ≤ 64; each `HS_ROUTE` a declared D_ROUTE, once per rule, `own` 0 or 1; `forward` / `forward_once` are DescribeInvalid. Absent: each route's `D_ROUTE_SPAN` alone. Loader: `PlaneDescribe.head_spans` (field `describe.head_span`). |
| `D_ROUTE_MEDIA` | 0x01C9 | Pod `RouteMediaRec { route: u32, accepts: u32, flags: u32, _r: u32 }`, no tail | (Media sessions, a declared plane capability; D-MEDIA-GENERIC-PATH) The route opens media sessions. A session on it may state RENDEZVOUS `RV_ACCEPT` at most `accepts` times (1..=1), and `RV_REMOTE` only with `MS_REMOTE` 1, after an accept, for an exchange opened `CARRIER_DATAGRAM` whose opening is `mirror` = that accepted client exchange. `MS_MIRROR_ONLY` 2: the route's datagram legs open by `mirror` only. `MS_REMOTE` needs `MS_MIRROR_ONLY`; any other flag bit, `accepts` outside 1..=1, `_r` != 0, an undeclared route or a second item for one route is DescribeInvalid `describe.route_media`. A route without the item states no RENDEZVOUS, on every unit (default closed). Core writes `STREAM_KIND` only on a declared route. A media session is a unit of its route: admitted, metered, limited and audited as the route's units are. Loader: `PlaneDescribe.route_media`. |
| `D_HEAD_READ` | 0x01CA | TEXT: a lowercase exact name `[a-z0-9-]{1,128}`, or such a name ending in exactly one `*` (a prefix; at least one byte before it) | (SECURITY, Z2-16) One client head field name this plane reads; repeatable, at most 64, none twice. A plane that states none is lent no client head field (fail closed); a field that is also a declared credential carrier is never lent. Off the grammar, a 65th item or a duplicate is DescribeInvalid `describe.head_read`. SDK `plane::head_read(d, name)`; loader `PlaneDescribe.head_read`; port `PlanePort::head_read()` (default empty). |
| `D_ROUTE_ISSUES` | 0x01CB | Pod `U32Rec { value: route, _r: 0 }`, no tail | (SECURITY + money, RETRO-ISSUE-GATE G2) The units of a declared route issue a credential (`I_ISSUE_FOR_RESOURCE`). For a unit of such a route core judges, before money and before any dial, that the caller issues as itself (the route has a ticket desk; the identity is not ticket-admitted, not anonymous, not delegated) and reserves one ticket-quota place, released if no issue: a refusal is pre-money `R_NOT_TRUSTED`, audited, nothing dialled, nothing billed. An issue on a route that does not state the item is refused (reason `undeclared_route`). The per-resource grant is still judged at the issue. The route must be a data route (no `ROUTE_*` class bit) whose caller class is `CALLER_HOLDER`; an undeclared route, a class bit, another caller class, a second item for one route or `_r` != 0 is DescribeInvalid `describe.route_issues`. At most one per route. Absent: no route of the plane issues. SDK `plane::route_issues(d, route)`; loader `PlaneDescribe.issue_routes`; port `PlanePort::route_issues(route)` (default false). |
| `D_REWRITE_KEY` | 0x01CF | TEXT: `[A-Za-z][A-Za-z0-9_-]{0,63}` | (SECURITY, PT2b F13G, Z2-35 old-key bypass) One top-level key a hook's REWRITE document may carry for this plane, a key its `rewrite` applies; repeatable, at most 16, none twice. Core hands the plane a REWRITE only when it is one JSON object whose every top-level key is stated here; any other REWRITE is the rewriting hook's failure (its fallbacks, then its `on_error`), counted `busbar_hook_rewrite_refused_total`, coded BUSBAR-6021, and never handed to the plane. A plane that states none is handed no REWRITE (fail closed). Off the grammar, a 17th item or a duplicate is DescribeInvalid `describe.rewrite_key`. BASE item (the plane fingerprint moves). SDK `plane::rewrite_key(d, key)`; loader `PlaneDescribe.rewrite_keys`; port `PlanePort::rewrite_keys()` (default empty). |

### Call records (new)
| Name | Num | Shape | Meaning |
|---|---|---|---|
| `I_ISSUE_FOR_RESOURCE` | 0x0154 | Pod `IssueRec { check: u32, flags: u32, ttl_s: u64 }` + nested `IR_RESOURCE`, `IR_RECORD`? | "Core, issue a single-use (flags `ISSUE_ONCE` 1) or reusable credential for the verified caller, good only for this resource." Core mints, seals, stores (replaces MINT/MT_*, BA-E8). ttl clamped by core. |
| `I_ISSUED` | 0x0155 | Pod `IssuedRec { check: u32, status: u32, expires_at_s: u64 }` + TEXT credential (status 0) | Core-built answer, delivered as `piece(FROM_CORE, 0, P_ISSUED)`. |
| `IR_RESOURCE` | 0x0156 | TEXT `<kind>:<value>` ≤ 256 | nested: the resource (a plane-declared resource kind and value). A request presenting the credential is admitted only to a route whose resource matches. |
| `IR_RECORD` | 0x0157 | BYTES ≤ `MAX_ISSUED_RECORD` (65_536) | nested: stored with the credential, handed back once as `PlaneReq.ticket_record`. |
| `CAT_MEMBER` | 0x0158 | TEXT | `render(RENDER_CATALOG)` input: one granted member of the route's walk kind (replaces CAT_MODEL). |
| `T_PROTOCOL` | 0x0159 | TEXT `[a-z][a-z0-9.+-]{0,31}` | Optional, right after UP_CARRIER / in UP_NEW's nested records: the protocol word; core picks the client transport whose `D_PROTOCOL` equals it (carrier must then be CARRIER_DEFAULT). Replaces CARRIER_GRPC / CARRIER_WEBSOCKET. |
| `RF_CONNECT_URL` | 0x015A | TEXT absolute URL ≤ 2048 | Follows a REFUSAL with code `R_CONNECT_REQUIRED` (P_ERROR / P_EXHAUSTED bytes): the opaque core URL where the caller consents to the upstream connection (D7). The plane only renders it. Replaces CONNECT/CONNECT_ANS. |
| `PROJECT_FIELD` | 0x015B | pair shape: TEXT key (a D_PROJECT_KEY) → TEXT value ≤ 1024 | `request` answer under RQ_PROJECT: one projection field for hooks. |
| `CONTENT` | 0x015C | BYTES ≤ 4 MiB | `request` answer under RQ_PROJECT: the content document of type D_CONTENT_TYPE (replaces CONVERSATION). `rewrite`'s argument is the same type. |
| `UP_OPEN` | 0x0178 | empty | The open request body (A1). Allowed only in exchange 0's `upstream` answer of a message session whose far-end carrier has no messages (not a WebSocket far end); anywhere else FAULT BadRecords. Core opens that exchange's request body and does not end it: the head states no body length (no `content-length`), the answer's opening UP_BODY goes out first without an end, and each later UP_MSG is more of the body (HTTP/2 DATA). **Only UP_END ends cleanly**: it alone gives the body its end (END_STREAM). UP_CUT, FINISH without UP_END, the caller gone, an error and every budget, ceiling or drain cut reset the stream (RST_STREAM) and never end it, also after the far end finished its answer. It rides only a session that states S_MULTIPLEX; on any other (HTTP/1.1) the attempt fails UnsentOpenRefused before a request byte is sent. |
| `CREDENTIAL` | 0x0179 | Pod `CredentialRec { check: u32, flags: u32 }` followed by the argument bytes | Request a credential operation under the session's admitted authority. Mint takes the JSON body of `POST /auth/delegate`. Revoke takes the UTF-8 delegate id. |
| `CREDENTIAL_ANS` | 0x017A | Pod `CredentialAns { check: u32, status: u32, exp: u64 }` followed by one `PAIR` on successful mint | Core echoes each check in request order through `piece(FROM_CORE, 0, P_CREDENTIAL)`, with `P_CREDENTIAL = 0x4000_0000`. The pair holds the id and signed bearer. Revoke and refusal carry zero expiry and an empty tail. |

### Consts (new)
- PlaneReq / routes: `CALLER_HOLDER: u32 = 1`, `CALLER_ANYONE: u32 = 2`, `CALLER_SIGNED: u32 = 3`.
- Media sessions: `MS_REMOTE: u32 = 1`, `MS_MIRROR_ONLY: u32 = 2` (RouteMediaRec.flags); `SK_MEDIA: u32 = 1`, `SK_CHANNEL: u32 = 2` (StreamKindRec.kind); EX_MSG flags `MSG_FLUSH: u32 = 16` (alone, empty tail, on a media stream of a rendezvous exchange: discard what is queued) and `MSG_PACED: u32 = 32` (with TEXT/BINARY: send at media time); either anywhere else is FAULT.
- `STREAM_KIND` 0x017E (call record, core-built): Pod `StreamKindRec { kind: u32, line: u32 }` + the opening's word (media kind or channel label); on a D_ROUTE_MEDIA route only, the first record after the stream's U64Rec in the stream's one P_HEAD piece, before its first message. A message on a stream with no such head is never delivered.
- `ISSUE_ONCE: u32 = 1`, `MAX_ISSUED_RECORD: u64 = 65_536`, `P_ISSUED: u32 = 0x400_0000`.
- The piece-flag word is full: the 32 `P_*` flags (retired names included, their bits reserved) are one bit each,
  and `P_PUSH` 0x8000_0000 took the last free bit. The next FROM_CORE piece is an ADDED record with its own word,
  never another `P_*` bit (`growth_items` asserts every bit distinct and the word full).
- `FK_TEXT: u32 = 1`, `FK_LABEL: u32 = 2`, `FK_CORE_SERVED: u32 = 4`, `FK_CORE_NAMED: u32 = 8`. Plane fact key range `FACT_KEY_FIRST: u32 = 0x300`, `FACT_KEY_LAST: u32 = 0x3FF`.
- Wants (FACT keys, 0x100 space): `W_MEMBER: u32 = 0x106` (FACT_TEXT: the member of the route's walk kind the request names; replaces W_MODEL), `W_NEEDS: u32 = 0x107` (FACT_TEXT `<want-key>=<decimal u64>`, repeatable: the member must carry tag `capacity.<want-key>` ≥ value; with FORWARD = initial need; in an answer whose ATTEMPT continues the walk (ATT_RETRY or ATT_HARD, any class) = the raised need for later members; replaces W_MAX_TOKENS and the context-window logic), `W_STICKY: u32 = 0x108` (FACT_TEXT ≤ 256: the sticky-routing key, under RQ_AFFINITY; replaces W_AFFINITY), `W_SIGHT: u32 = 0x109` (FACT 1, with FORWARD and W_UPSTREAM on an operator-admitted ROUTE_ADMIN route only: the operator's sighting fetch of that one member, e.g. a connect verb's listing request (an A2A card GET, an MCP `tools/list`); core walks the named member with TGT_SIGHT, sends only plain HTTP request/reply exchanges (no WebSocket, no message) and opens no unit; in any other session the walk reaches no member, R_NOT_TRUSTED; an operator FORWARD without it is never a sighting).
- Failure classes: `FC_RETRY_ELSEWHERE: u32 = 11` (this member cannot serve this request; another may, possibly with W_NEEDS), `FC_MEMBER_DOWN: u32 = 12` (the member is unusable for every request until its breaker recovers; replaces BILLING). `FC_CLIENT` (1) is the plan's FC_CLIENT_FAULT (no new number; CONTENT_POLICY maps to it).
- Units: `UNIT_COUNT` is the unit of every counted class (token classes included); the class text is the unit word core prices (D3). `UNIT_TOKENS` (2) is retired (it is on `plane::RETIRED_VALUES`; a describe stating it is refused): a plane states its token classes as `UNIT_COUNT` and names their total with a `D_UNIT_SUM`. `W_MAX_TOKENS` (0x103, nothing read it) is retired the same way; the request cap is a `PROJECT_FIELD` under the plane's own name.
- Carriers (E01-C12): kept core carriers DEFAULT 0, `CARRIER_DATAGRAM: u32 = 4` (formerly `CARRIER_RTC`), STDIO 5. `CARRIER_HTTP` 1, `CARRIER_GRPC` 2 and `CARRIER_WEBSOCKET` 3 are retired: a plane states `T_PROTOCOL` with CARRIER_DEFAULT.
- Target.flags (DESIGN-REFINE section 13): `TGT_CALLER_OWNED: u32 = 2` beside `TGT_SIGHT` 1: core set it because this attempt presents the caller's own credential (upstream credentials passthrough, or an outbound binding in caller mode).

### ADDED items, plane revision 4 (H-MCP-AUTHZ; PM ABI ruling: additive)
- `F_MEMBER_REFUSAL: u32 = 0x20E` (`since = 4`; a protocol fact, FACT_TEXT 1..=1024 bytes, `plane::MEMBER_REFUSAL_MAX`):
  the member's `Bearer` challenge, stated in a `piece(FROM_UPSTREAM)` answer beside `ATTEMPT(…, FC_AUTH)` on a member
  401/403, at most once. Repeated `WWW-Authenticate` headers are joined and the `Bearer` challenge chosen; a challenge
  over the bound is never stated; `error_description` is never logged. As a FACT number, empty, over the bound,
  twice, in any other answer, or from an image built below revision 4 it is FAULT BadRecords. Typed: the plane
  states it with `fact_text(plane::F_MEMBER_REFUSAL, text)`. Core reads it only for a STYLE_CALLER |
  STYLE_CHALLENGE member (IF §12.12 C1-C6); every other binding ignores it (C6).

### ADDED item, plane revision 4 (F4 asks on output-gated routes; owner ruling R6.15 (ii), 1 Dec: one additive word)
- `F_ASK_PENDING: u32 = 0x20F` (`since = 4`; a protocol fact, FACT number): the client output of this
  `piece` answer (FROM_UPSTREAM, or the FROM_CORE answer, e.g. P_COMMITTED, that writes an ask once its record
  exists) is an ask the caller must answer before the far end goes on (an MCP
  `sampling/createMessage` or `elicitation/create` relayed on a route with an output gate). 1 = pending; 0 = none, the
  same as absent. Stated beside the answer's to-client records, at most once; as FACT_TEXT, any other value, twice,
  with no to-client record, in any other answer, or from an image built below revision 4 it is FAULT BadRecords.
  Typed: `fact(plane::F_ASK_PENDING, 1)`. Core reads it only on an output-gated unit: while the unit's latest piece
  answer states 1, the held output window is screened and handed on at once rather than held to a full window or
  END; the next piece answer without it clears it. Absent, the window is held exactly as at revision 3, so an image
  built at revision 3 or below is untouched.

### Superseded plane items

Retired tags: `CAT_MODEL` 0x0115, `MINT` 0x011D, `MINTED` 0x011E, `CONNECT` 0x0121, `CONNECT_ANS` 0x0122, `MT_SCOPE` 0x0126,
`MT_AUDIENCE` 0x0127, `CN_UPSTREAM` 0x0128, `CN_RETURN_TO` 0x0129, `MT_PREFIX` 0x014F, `MT_RECORD` 0x0150,
`D_DIALECT` 0x0181, `D_DIALECT_AUTH` 0x0186, `DA_KEY_HEADER` 0x0187, `DA_OWN_HEADER` 0x0188, `DA_PASSTHROUGH_HEADER`
0x0189, `DA_FAMILY` 0x018A, `DA_SIGN_SERVICE` 0x018B, `DA_REGION_AFTER` 0x018C, `DA_REGION_DEFAULT` 0x018D,
`D_ROUTE_CRED_HEADER` 0x018E, `D_ROUTE_CHALLENGE` 0x019B, `RESOURCE_DIALECT` 0x016E, `RESOURCE_MODEL` 0x016F,
`RESOURCE_POOL` 0x0172. These tags and 0x0107..=0x0109 are on `plane::RETIRED_TAGS`.
Values: `AUTH_PRINCIPAL` 1, `AUTH_OPTIONAL` 2, `AUTH_PUBLIC` 4, `AUTH_TICKET` 8, `AUTH_SIGNED_INGRESS` 16,
`AUTH_OPERATOR` 32, `MINT_ONCE`, `MAX_TICKET_RECORD`, `P_MINTED` 0x4000, `P_CONNECT` 0x1_0000, `CONNECT_BEGIN/STATUS/
REVOKE`, `CONN_*`, `CARRIER_GRPC` 2, `CARRIER_WEBSOCKET` 3, `W_MODEL` 0x100,
`CARRIER_HTTP` 1, `CARRIER_RTC` (name only; number 4 stays as CARRIER_DATAGRAM), `W_CAPABILITY` 0x102 and `W_AFFINITY` 0x105 (PT2b F12, retired, on `plane::RETIRED_VALUES`), `F_MODEL`/`F_MEMBER` 0x200 and `F_TASK_ID` 0x206, `F_UPSTREAM_REQUEST_ID` 0x208 and `F_UPSTREAM_STATUS` 0x209 (PT2b F12, retired, on `plane::RETIRED_VALUES`), `D_UPSTREAM_CARRIER` 0x01CC (PT2b F22R, retired, on `plane::RETIRED_VALUES` and the retired tags), `F_TOOL` 0x207 (the name only: the fact is `F_NAMED_UNIT`, same number), `FC_CONTEXT_LENGTH` 4, `FC_BILLING` 5,
`FC_CONTENT_POLICY` 10, `PRESENT_HEADER`/`PRESENT_SIGN` words, `USES_CONVERSATION`.
Reworded (kept): `D_ROUTE_RESOURCES` (no plugin names; kind terms only). Retired by INTERFACE-MOVE row 1-I (no plugin
stated them; numbers on the plane retired lists, never reused): `D_ATTEMPT_CLASS` 0x0198, `SELECTED_RESOURCE` 0x0160,
`PREPARED_ESTIMATES` 0x0161, `PREPARED_ESTIMATE` 0x0162, `ATTEMPT_USAGE` 0x0163, `ATTEMPT_USAGE_END` 0x0164 and the fact
bits `FB_ATTEMPT_USAGE` (1 << 1) and `FB_PREPARED_ESTIMATES` (1 << 2); `D_PROVIDER_SCHEMA` = "the plane-owned keys of a providers-library entry".

---

## Auth (kind 3)

### Describe items (new)
| Name | Num | Shape | Meaning |
|---|---|---|---|
| `D_CHALLENGE` | 0x0186 | TEXT 1..=256 | The `WWW-Authenticate` value core sends on a 401 for a route this instance is bound to. Placeholders `{public_url}` and `{mount}` are substituted by core at mount. ≤ 1. Replaces the plane's D_ROUTE_CHALLENGE. The text may hold only these two brace words; any other is DescribeInvalid (E01-C9, `auth::challenge_ok`). |
| `D_CARRIER` | 0x0187 | Pod `CarrierRec { place: u32, flags: u32 }` + nested `DC_FIELD`, `DC_SCHEME`? | A credential carrier this instance reads: place `CF_HEADER` 1 / `CF_QUERY` 2 / `CF_COOKIE` 3; flags `CF_PROOF` 1 (a proof field presented with a credential, e.g. a sender-constraint proof). Valid in describe (image-wide) AND in the `open` answer (instance-specific, from settings). Core strips every declared carrier of every admitted instance from upstream requests (E04, security) and hands the presented ones to VERIFY. Replaces D_CRED_HEADER. ≤ 16 per instance. |
| `DC_FIELD` | 0x0188 | TEXT lowercase `[a-z0-9-_]{1,128}` | nested: field (header/query/cookie name) |
| `DC_SCHEME` | 0x0189 | TEXT `[A-Za-z0-9._-]{1,32}` | nested: the scheme word a header value starts with (e.g. `Bearer`); absent = raw value |
| `D_SERVE_PUBLIC` | 0x018A | Pod `ServePublicRec { methods: u32, flags: u32 }` + TEXT path pattern | A public route core mounts for this instance and serves through `serve` (no caller authentication; core rate-limits and applies body caps). methods = route1 method bits; flags `SP_WELL_KNOWN` 1 = mounted at `/.well-known/<pattern>` (RFC 8615), else under `/auth/<instance>/<pattern>`. Generalises the provisioning mount. Requires M_SERVE. ≤ 16. |
| `D_STYLE_SCHEMA` | 0x018B | nested: TEXT style word (one of D_OUTBOUND_STYLE), TEXT JSON Schema | The settings schema of one outbound style's binding (`identity-providers.<n>.settings`); core validates generically. ≤ 1 per style. |
| `D_JUDGE_CREDENTIAL` | 0x018C | TEXT style word (one of D_OUTBOUND_STYLE) | A pure config-time credential judgement: this image's `check` judges that style's credential when core hands it resolved. For each outbound binding of that style `busbar --validate` runs one more DRY_RUN `check` in which every D_SECRET_PATH node is bound as a D_REF_PATH node (the resolved value as a JSON string, registered in the instance's scrub set); no Need, no host call. A REFUSED answer is rendered `config_provider_credential_invalid` with the image's text verbatim. Core never reads the credential's contents (KA-F34); an image that states no such item is never called this way. ≤ 1 per style, else DescribeInvalid (`describe.judge_credential`). |
| `D_RESOLVES_OFFLINE` | 0x0182 (secret) | empty body | (wave 2) This secret image resolves a reference with no operator instance settings and no network (one process-shared instance); core may resolve its references at `--validate` and config time. Only an image compiled into the signed shipped binary may state it; a dropped-in image stating it is refused at admission (`DescribeInvalid`, `describe.resolves_offline`, with a diagnostic naming the image). At most one; twice, or a non-empty body, is DescribeInvalid (`describe.resolves_offline`). Core's `SecretAxis::resolves_offline` answers it for the compiled-in image only. SDK: `secret::resolves_offline(d)`. |

### Call records (new)
| Name | Num | Shape | Meaning |
|---|---|---|---|
| `V_METHOD` | 0x0119 | TEXT | VERIFY input (record form) |
| `V_URL` | 0x011A | TEXT absolute URL | VERIFY input: scheme://authority/path?query as the client addressed it (proofs that bind the URL) |
| `V_FIELD` | 0x011B | pair shape name → value | VERIFY input: every presented carrier declared by this instance, proof fields included, and nothing else |
| `CHAIN_SEED` | 0x010E | bytes 1..=1024 | OUTBOUND answer of a STYLE_FRAME style only (required there, FAULT from any other style): the first state of the held stream's message chain. Opaque to core; it may carry the style's session material. Kept per far-end attempt, never cached or shared, wiped with the attempt. |
| `AUTHORIZATION_ENDPOINT` | 0x010F | TEXT, 1..=2048 bytes (`AUTHORIZATION_ENDPOINT_MAX`) | INTERFACE-MOVE row 26. The `open` answer only, written by `Open::settled`, LAST (after INSTANCE and any CONFIG / CORE_CFG*), at most one: the browser-redirect authorization endpoint the plugin found at open (OIDC discovery), stated only when no BROWSER_REDIRECT D_ENDPOINT_PATH position holds an operator value. Core judges it once: an absolute `https` URL (`http` only on an IP loopback or `localhost` host), no user info; it pins the URL's ORIGIN for the generation as the one origin that instance's browser login may be sent to. It grants nothing else (no fetch or private reach, never an operator-named host, never written back); nothing re-states it at refresh. Beside an operator value at a browser-redirect position, or unusable: the open is refused. A second one, one a record follows, or one in any other answer: FAULT. `--validate` prints where each auth instance takes its origin; a changed stated origin between generations writes one `plugin.authorization_origin_changed` audit row. |
| `FR_PAYLOAD` | 0x0136 | bytes | FRAME input: the message to wrap (possibly empty; an empty one without FRAME_LAST is passed to the style, which may refuse it) |
| `FR_CHAIN` | 0x0137 | bytes 1..=1024 | FRAME input: the current chain state (CHAIN_SEED, then each FR_CHAIN_NEXT) |
| `FR_HEAD` | 0x0138 | Pod `FrameRec { flags: u32, _r: u32 }` | FRAME input: flags `FRAME_LAST` 1 = the orderly end (empty payload; the answer is the terminator) |
| `FR_OUT` | 0x0143 | bytes ≤ payload + 4 KiB | FRAME answer: the whole wrapped message; core writes it as one binary message on a message carrier |
| `FR_CHAIN_NEXT` | 0x0144 | bytes 1..=1024 | FRAME answer: the next chain state; core replaces the state only on OK, so a failed call never advances the chain |

### FACT keys (new; verdict facts in a `verify` answer)
- `VF_AUDIENCE: u32 = 0x105` (FACT_TEXT ≤ 512): the opaque audience the credential is bound to; core compares it with the route's configured audience (D6). Absent = unbound; a route with a configured audience then refuses.
- `VF_BOUND: u32 = 0x106` (FACT 1): the credential is sender-constrained and its proof (a CF_PROOF carrier) verified. Absent on a sender-constrained credential = the plugin refused (core never parses `cnf`).
- `VF_LIVE_UNTIL: u32 = 0x107` (FACT seconds since epoch): the verdict stands until then; a session outliving it is re-verified or closed by core.

### Consts (new)
`CF_HEADER: u32 = 1`, `CF_QUERY: u32 = 2`, `CF_COOKIE: u32 = 3`, `CF_PROOF: u32 = 1`, `SP_WELL_KNOWN: u32 = 1`.
`STYLE_FRAME: u64 = 8` (D_STYLE_FLAGS: the style wraps every message of a held stream; DescribeInvalid unless the image states
`M_FRAME` and the same style also states `STYLE_PER_REQUEST`, and never with `STYLE_CALLER`), `M_FRAME: u64 = 1 << 5` (the optional
async `frame` method, slot 5), `FRAME_LAST: u32 = 1`. Core never requires a custody read per frame; the plugin reads its credential
through custody per call as `outbound` does. Until core frames held streams (A1-CORE-FRAME) the kernel refuses at boot any binding
of a STYLE_FRAME style.

### ADDED items, auth revision 2 (H-MCP-AUTHZ; PM ABI ruling: additive)
Routine ADDED items (`added {}` in `kinds/auth.rs`): hashed into `auth::ADDITIONS_FP`, never `auth::FP`, so an
image built at revision 1 keeps loading, is never sent them and cannot state them (floor 1).

| Name | Num | Shape | Meaning |
|---|---|---|---|
| `L_CHALLENGE` | 0x012C | TEXT 1..=1024 (`auth::L_CHALLENGE_MAX`) | BEGIN input of a caller-connection login whose style states `STYLE_CHALLENGE`: the member's `Bearer` challenge (the plane's `F_MEMBER_REFUSAL`) the caller's connect URL was minted with. Sent only when the connect row carries one (IF §12.12 C5). `since = 2, absent = not_stated`. Typed: `LoginIn::challenge()`, `LoginRecord::Challenge`. |
| `L_PRIOR_GRANT` | 0x012D | bytes | BEGIN input beside `L_CONNECT` of a `STYLE_CHALLENGE` style: the caller's stored grant for the upstream, exactly the `O_CALLER_GRANT` bytes (opaque to core), when core holds one, so a step-up keeps what the caller holds (C2). `since = 2, absent = not_stated`. Typed: `LoginIn::prior_grant()`, `LoginRecord::PriorGrant`. |

`STYLE_CHALLENGE: u64 = 16` (`since = 2`; D_STYLE_FLAGS: connect after the member's challenge). Only with `STYLE_CALLER`
on the same style: DescribeInvalid (`describe.style_flags`) otherwise, as `STYLE_FRAME`'s rules are written. From an
image built below revision 2 the bit reads as not stated (`Registry::style_flags`), so the binding keeps connecting
before any dial. Typed: `Style::CHALLENGE`. The core rules it turns on are C1-C6 in [plugins.md](plugins.md#connect-after-the-members-challenge-auth-style_challenge-plane-fact-f_member_refusal).

### Superseded (auth; still in the 1.6.0 interface)
Tags: `D_CRED_HEADER` 0x0180, `L_CODE_CHALLENGE` 0x0129, `L_CODE_VERIFIER` 0x012B.
Kept, reworded: `L_NONCE` 0x012A = a single-use random value core minted and bound to the login's sealed state row;
the plugin mints any protocol proof (PKCE) itself with the host `random` and digest services and keeps it in STATE
(sealed by core, D7). `D_OUTBOUND_STYLE` examples name no plugin.

---

## Hook (kind 4)

### Call records (new; nested in CANDIDATE unless stated)
| Name | Num | Shape | Meaning |
|---|---|---|---|
| `C_MEMBER` | 0x010C | TEXT | the candidate member's name (replaces C_MODEL) |
| `C_TAG_PAIR` | 0x010D | pair shape key → value | one generic member attribute: `capacity.<name>` = the amount as decimal text, one per capacity the member states (core reads no name) |
| `P_FIELD` | 0x0115 | pair shape | view: one plane projection field (PROJECT_FIELD copied) |
| `CONTENT` | 0x0116 | BYTES | view: the plane's content document (only with FB_WANTS_CONTENT); REWRITE's body is the same type |

`C_PROVIDER` (0x0102) = the providers-library entry name (D2), reworded. `C_COST_TERM` (0x0104) is the plan's
`C_COST_CLASS` (price per declared class; no new number).

### FACT keys (new)
`S_CONTENT_TYPE: u32 = 0x116` (FACT_TEXT: the plane's D_CONTENT_TYPE), `S_STAGE_MEMBER: u32 = 0x117`
(FACT_TEXT, replaces S_STAGE_MODEL), `S_GROUP: u32 = 0x118` (FACT_TEXT: the member group the request walks,
replaces S_POOL). **`S_PLANE` (0x119) is WITHDRAWN** (E01-C7): it is in `hook::RETIRED_VALUES` now; a hook reads
content by `S_CONTENT_TYPE` only; `S_INGRESS_PROTOCOL` retires with no replacement.

### Superseded hook items

Retired tags `C_MODEL` 0x0101, `B_POOL` 0x010B. Values `S_POOL` 0x10F, `S_INGRESS_PROTOCOL` 0x110, `S_STAGE_MODEL` 0x115,
`C_HAS_CONTEXT_MAX` 8, `C_HAS_COST` 16 (PT2b F5: retired with `CandidateRec.context_max` and `cost_per_mtok_micros`, on `hook::RETIRED_VALUES`; a capacity is a `C_TAG_PAIR` attribute, a price is the cost terms; `FB_WANTS_PROMPT` is renamed `FB_WANTS_CONTENT`, bit 1 kept), `USES_CONVERSATION`. Retired (never reused): `REQUEST_HAS_MAX_TOKENS` (RequestView.flags bit 0) and the `RequestView.max_tokens` member, with the C `RequestView` itself, which the 1.6.0 interface no longer carries (a hook reads the request through the hook kind's records and `S_*` signals); `PJ_MAX_TOKENS` 0x16 (on `fail::fact::RETIRED_VALUES`). Generic `CONVERSATION` (records 0x0030, vocab
`conversation1`) and the PJ_* chat keys leave the interface.

### ADDED items, hook revision 2 (packaged guardrails, DESIGN v12 E2/E11; owner ruling 1 Dec: in the rev-4 lock)
Routine ADDED items (`added {}` in `kinds/hook.rs`): hashed into `hook::ADDITIONS_FP`, never `hook::FP`, so an
image built at revision 1 keeps loading, is never sent them and is never bound as a send or output hook (floor 1).
The keys skip the retired 0x115 and 0x119; there is no plane fact (a hook infers the format, in the SDK).

| Name | Num | Shape | Meaning |
|---|---|---|---|
| `PRIOR_TAIL` | 0x0117 | bytes (view) | the last `output_overlap_bytes` already released (output) or sent (send) in the unit, read-only, under the same grant and amendment as CONTENT; absent on the first window. `since = 2, absent = not_stated`. Host: `codec::hook::encode_prior_tail`. Typed: `View::prior_tail()`. |
| `STAGE_SEND` | 5 | S_STAGE value | the send point: CONTENT is upstream-bound wire bytes (one exchange body, whole message, channel write). POINT_ROUTE = a send gate, POINT_NOTIFY = a send tap. Typed: `stage::SEND`. |
| `S_WIRE_FORMAT` | 0x11A | FACT_TEXT | the content's wire format word when core knows it (send: the member protocol; output: the plane's ingress label). |
| `S_RESEND` | 0x11B | FACT 1 | this hook already screened this content on an earlier attempt (S1 only). |
| `S_DEADLINE_MS` | 0x11C | FACT | milliseconds left before the call's deadline. |
| `S_FINAL` | 0x11D | FACT 1 | this window ends the unit (core saw its End). |
| `S_GRANT` | 0x11E | FACT `GRANT_RO` 1 / `GRANT_RW` 2 | the call's content grant; a REWRITE under `GRANT_RO` is a failure (fail closed). |
| `S_RELEASE_LEN` | 0x11F | FACT | output gates: the offset in CONTENT where the held-back tail begins (informational). |
| `S_PATH`, `S_METHOD` | 0x120, 0x121 | FACT_TEXT | the request path (query removed; send: relative to the member base URL) and method. |
| `S_MESSAGE_KIND` | 0x122 | FACT `MESSAGE_TEXT` 1 / `MESSAGE_BINARY` 2 | messages: text or binary. |
| `S_HEAD_PATH` | 0x123 | FACT_TEXT | messages and channel writes: the head path of the held exchange or channel, query removed. |

Reused, not added: `S_CONTENT_TYPE` (every window carries the content's type), `S_STATUS` (the response head status
on output windows), `S_ATTEMPT`, `S_STAGE_MEMBER`, `S_STAGE` (direction: `STAGE_SEND` or `STAGE_OUTPUT`). At
`STAGE_SEND` and `STAGE_OUTPUT` the `REWRITE` body is the content's wire bytes, sent or released exactly (no plane
call, no `D_REWRITE_KEY` check, no re-parse). Bind (`hook::STAGE_SEND_SINCE`, `codec::hook::bind_send_output`): a send
or output gate needs `POINT_ROUTE` in D_POINTS, a tap `POINT_NOTIFY`, and the image at hook revision 2 or later.
Typed: `Signal::{WIRE_FORMAT, RESEND, DEADLINE_MS, FINAL, GRANT, RELEASE_LEN, PATH, METHOD, MESSAGE_KIND, HEAD_PATH}`,
`grant`, `message_kind`, and (E11) `Verdicts::metric(id, op, value, labels)` / `Verdicts::count(id, n, labels)` with
`metric_op`, written after the verb.
---

## Export (kind 5)
- Describe item `D_SCOPES_PATH = 0x4001` (TEXT: an RFC 6901 config pointer): core writes the pull scopes its
  metric producers declare there before `check` and `open`, a JSON array of `{"scope": n, "path": "/.."}` in scope
  order (today the recorder's general registry at `/metrics` and the hook families at `/metrics/hooks`,
  `busbar_ports::export::PRODUCER_SCOPES`). An image stating it serves exactly those scopes, mounted by core, and
  `render` is handed their ids: it states no D_SCOPE and names no scope id or path. At most once, only with
  M_RENDER, never beside D_SCOPE (DescribeInvalid); the operator may not write that position. SDK:
  `export::DescribeExt::scopes_path(pointer)`. D_SCOPE stays for an image that serves its own fixed scopes.
- Need (generic, `need.rs`): `APPEND: u32 = 10` — append the given bytes to the file destination granted to this
  instance (`{"$dest": n}`); core owns path, rotation and pruning by its own policy. Replaces D_DEST_PATH's
  rotation semantics (the APPEND answer record stays).
- Record fields (`busbar-contract/src/export_stream.rs`): `attr.<key>` (one per FK_LABEL fact, opaque key/value) and
  `usage.<class>` (count per declared class). The `fields:` projection selects them by these text forms.
  Beside them (D389, additive), the `logs` record carries what the unit's ledger line sealed, delivered as it
  seals: `attributes` (an object, equal to `GET /records` `attributes`: each RECORD ATTRIBUTE, FK_CORE_SERVED /
  FK_CORE_NAMED, under its declared name) and `usage` (`{"classes":{<class>:<count as decimal text>}}`, equal to
  `GET /records` `usage.classes`). Fields `attributes` and `usage`; both in the `logs` default field set.
- Retired (F10): stream ids 7 and 8 (`RETIRED_STREAMS`: 1.5.5's `prompts` and `completions`; an image naming either
  in D_STREAMS is DescribeInvalid, the numbers are never reused); the core fields `provider`, `units_in`, `units_out`,
  `request_items`, `content`, `end_reason` (bits unused). Superseded: the field Member; `D_DEST_PATH` 0x4000
  rotate/keep keys (path only).

## Store (kind 1)
- `R0_ROW: u8 = 8` — a generic legacy row. Key = `[8] ‖ TEXT table id ‖ PK cells`; value = first CELL TEXT table id
  (the store's own legacy table name), then the row's cells in source column order, named by the table's `R0_HEAD`.
  Core's migrate reads them by name and gives them meaning through the plane-declared legacy map (E16).
  SUMMARY counts per tag `1..=LAST`, LAST = `R0_ROW` (8); `R0_HEAD` rows are not counted.
- `R0_HEAD: u8 = 9` — the head of one legacy table, emitted once before its first `R0_ROW`. Key = `[9] ‖ TEXT table
  id`; value = TEXT table id; INT role (1, 5 or 6: the R0 tag the table's records held in 1.5.5); INT pk_cells (key
  cells after the table id in each R0_ROW key); one TEXT 1.5.5 reference name per column, in R0_ROW value order.
  A row with no head, a duplicate name, an unknown role, or a cell count differing from its head: refused BOUNDS,
  nothing imported (DESIGN-REFINE §1; supersedes ARCH-X08's proposed `R0_ROW_NAMES`).
- `FB_ATOMIC_COMMIT: u64 = 0b100` — store `D_FACTS` bit (designer ruling 3, the money cold path). Declares that one
  `commit` applies the slot row, every `FENCE`, the guard, every `PREDICATE` and every `MUTATION` together or none of
  them, on any error, timeout, cancellation or connection loss. Every `FENCE`, the guard and every `PREDICATE` are
  judged before the first `MUTATION` is written, and an answer that applies nothing (FENCED, STALE, OPID_CONFLICT,
  CONDITION_CONFLICT, TIME_GUARD_FAILED, CAPACITY_REFUSED, a REFUSED or FAILED status) leaves no `MUTATION`
  written: at most an evaluated verdict's own slot row, written with that verdict. Required: a store image that does not declare it is refused at `check` (`--validate`) and at `open`
  (`OpenError::Config`, `R_CONFIG`, BUSBAR-3180) before any read or write. A store states in its describe doc
  which native mechanism makes the claim true (one transaction, one script whose checks all precede its first
  write, one mutex). Adding the bit moves the store fingerprint (`ci/abi.pin` `store` line). That slot row is the
  writer's (slot, seq) record of the evaluated CONDITION_CONFLICT or TIME_GUARD_FAILED verdict, never visible to
  `read` or `scan` as data: a replay of the same candidate at that (slot, seq) answers the recorded verdict, and a
  different body there is OPID_CONFLICT. A FENCED answer writes not even its slot row.
- The commit bound (interface move row 12b, no new item): the largest encoded `commit` a store instance accepts is
  its describe `max_out` (`Describe::max_out`, D_MAX_OUT, clamped by core), read by core as
  `PersistenceBackend::max_commit_bytes`; core sizes every commit it builds under it. `INFO` (InfoRec) is unchanged
  and carries no second bound. A store that accepts less than it declares is a store defect, caught when it refuses
  (a journal group: BUSBAR-1019). The floor is 256 KiB (`MIN_COMMIT_BOUND`): a store declaring a smaller bound is
  refused at boot, by name, when its journal opens (`CommitBoundTooSmall`).
- Superseded (still in the 1.6.0 interface): `R0_KEY` 1, `R0_USAGE` 5, `R0_METERING` 6 column-order documentation (the values stay
  reserved).

## Transport (kind 7)
| Name | Num | Shape | Meaning |
|---|---|---|---|
| `D_SCHEME` | 0x0183 | Pod `SchemeRec { default_port: u32, flags: u32 }` + TEXT scheme `[a-z][a-z0-9+.-]{0,31}` | A URL scheme this transport dials/serves. flags `SCH_TLS` 1, `SCH_DATAGRAM` 2. ≤ 8. Core's scheme table is built from these (no literals). |
| `D_UPGRADE_WORD` | 0x0184 | TEXT | The HTTP upgrade token this transport takes a conn over for (ROUTE_UPGRADE). ≤ 4. |
| `D_MESSAGES` | 0x0185 | empty | The transport frames messages (MSG_TEXT/BINARY/FIN) rather than a byte stream. |
| `D_OWNED_HEAD` | 0x0186 | TEXT lowercase field name | A head field the transport owns on upgrade (core neither forwards nor validates it). ≤ 16. |
`D_PROTOCOL` (0x0181) = the protocol word a plane's T_PROTOCOL names (reworded). Datagram security wording:
"secure datagram path" (D8). Consts: `SCH_TLS: u32 = 1`, `SCH_DATAGRAM: u32 = 2`.

Idle notice (additive, nothing renamed or renumbered):
| Name | Num | Shape | Meaning |
|---|---|---|---|
| `D_IDLE` | 0x0187 | empty, ≤ 1 | The transport takes the idle notice. Core sends `E_IDLE` to no image that does not state it (an older image is never sent what it does not know). Loader: `TransportDeclares.idle`, `TransportPort::idle_notice()` (default false). |
| `E_IDLE` | const `u32 = 256` | emit piece: stream 0, arg 0, credit 0, no entry, alone in the set | The idle notice (ROLE_SERVER sessions): core's housekeeping tick (`advanced.usage_flush_interval_ms`, the listener's `ReadHolders` tick) found the session with no stream open and no byte read since the tick before. The transport lets go, wiped, of what it keeps between messages (parse and write buffers; transport-http: hyper's HTTP/1.1 connection state) and makes it again when bytes next arrive; protocol state that must persist (HTTP/2 settings, HPACK tables) is kept. At most once per idle spell. Answer: no record but METRIC, else FAULT BadRecords; the session stays open. SDK mirror: `memio::records::piece::IDLE`. |
| `D_FLUSH` | 0x0188 | empty, ≤ 1 | The datagram transport takes `E_FLUSH` (const 512: alone, no entry: discard what is queued on that stream). Core sends it to no other image. SDK mirror `memio::records::piece::FLUSH`. |
| `D_PACED` | 0x0189 | empty, ≤ 1 | The datagram transport takes `E_PACED` (const 1024: beside E_BODY only: send at media time). To any other image the body goes without the bit. SDK mirror `piece::PACED`. |

Generic datagram paths (D-MEDIA-GENERIC-PATH; core names no connectivity-check protocol). Core binds one UDP port per
datagram session (`ConnInfo.local`). 0x0110 and 0x0111 (the session's connectivity-check credentials, the far end's
candidate lines) and their record and flag are retired.
| Name | Num | Shape | Meaning |
|---|---|---|---|
| `PATH_TARGET` | 0x011F | TEXT `ip:port` | Datagram answer: a far address the session wants to reach. Core judges it with the egress guard before a path id exists or a byte goes to it: EV_PATH(PATH_NEW) or EV_PATH(PATH_DENIED), audited `datagram_target_denied`. |
| `PATH_PROVEN` | 0x0120 | Pod `PathReqRec`, from = 0 | Datagram answer: the session's own reachability proof passed on `path`. Core accepts it only if it has itself received a datagram from that address on the session's port since the path was made (EV_PATH(PATH_VERIFIED)), else EV_PATH(PATH_REJECTED). Until then sends to the path are held to core's unproven-path budget (size and rate); SECURE needs a verified path; DG_SECURED goes only to the bound path; a bound path silent for 30 s ends the session. |

Bytes taken (interface move row 18). Every `ingest` and every `timer` answer states, exactly once, how much of its
input the session consumed; what it leaves is core's and is never dropped.
| Name | Num | Shape | Meaning |
|---|---|---|---|
| `TAKEN` | 0x0121 | Pod `U32Rec` | Answer of `ingest` (at most the input's length) and `timer` (0). Missing, twice, larger, or in any other answer: FAULT BadRecords. Accepted connection: bytes left after a request core read to its end are the next request, held (nothing more is read) and offered first once that request is answered; after an answer core ended before its request was read to its end, or after NO_NEW_STREAMS / CLOSE, they are never offered and the session closes after the answer. Dialled connection: bytes left after a complete answer close the session (never reused), counted and audited `transport_residue_closed` (one row per window per instance). TAKEN 0 of a non-empty input twice in a row: FAULT BadRecords. |

## Need classes
`need::egress::PROVIDER` (1) stays: the class of a providers-library dial (D2); doc names no plane.

`need::op::CHILD: u32 = 11` (DESIGN-REFINE section 23, card R44) — a generic core service: run the one child
request this instance's configuration grants (`hooks.<name>.child_dispatch`, core's key, never the hook's
settings). NeedRec: `flags` = 0, `a` = `b` = `secret` = `trust` = 0, arg0 = the payload, args 1..=3 empty; any
other field set is INVALID (the plugin names no plane, route, member, credential or URL). Result: `a` = the
child route's status (u16), data0 = the answer body. Statuses: DENIED (no grant, outside a parent unit, parent
has no principal, refused at approval or by one of the caller's limits), LIMIT (payload or answer over the grant's bytes, or the spend cap),
TIMEOUT, UNAVAILABLE (no room for a nested unit, or the caller's admission is down for an outage or a drain); a second CHILD in one parent unit answers the first result. Row: hook only. Plugin side:
`need::child(payload)` / `HostExt::child(payload)`, a Need future resolving to `Result<ChildAnswer, NeedErr>`
(`ChildAnswer { status: u16, body: SecureVec }`). Host side: `Need::Child { payload }`, `Needs::child` (a host
that serves no grant answers DENIED). In the `mechanism!` block: moves CORE_FP like APPEND did.

`need::need_flag::REC_SEALED: u32 = 0x8` (H-MCP-AUTHZ N1; PM ABI ruling: additive, core 2.1; PT2b must
carry it) — a generic, kind-generic RECORD bit: any kind whose row allows RECORD may set it. The RECORD flags word
holds the sub-op in its low three bits (REC_GET 1 ..= REC_COMMIT 6; no mask constant is a contract item); REC_SEALED
is the lowest free bit above them. It is valid on REC_GET, REC_PUT and REC_CLAIM only, each otherwise exactly the plain
op's shape (same `a`/`b`, same arguments); on REC_DEL, REC_LIST, REC_COMMIT, alone, or beside an unknown bit it is
INVALID. Core seals the value at rest: AES-256-CTR, then HMAC-SHA256 over the binding, the IV and the ciphertext,
both keys HKDF-SHA256-derived from core's at-rest key (`auth.signing_key`, as caller connections) under the label
`busbar.records.sealed.v1`, all through the `busbar-crypto` facade (kernel `row_seal.rs`, the one construction caller
connections also use). The MAC binds (plugin, instance, scope, key), so a row copied to another key, scope or instance,
altered, or read under another at-rest key does not open (UNAVAILABLE, never data). A sealed GET of a plain record, and
a plain GET, LIST or COMMIT EQUALS of a sealed one, is INVALID; ABSENT, PRESENT, CLAIM and DEL judge presence only and
work on either form; a COMMIT PUT always writes a plain record (the nested REC_PUT's flags are a different word,
`records::commit`, and do not carry the bit). The expiry stays in the clear (TTL and sweep work unchanged). A node with
no at-rest key, and a config that names no `store:` (UD-09: core runs on its process table), answer every sealed Need
DENIED and write nothing (`RecordsDenied::Refused`, new, additive); plain RECORD Needs on a store-less config keep
working for the life of the process, unchanged.

**No store vs an outage (the rule a plugin applies).** DENIED is never a RECORD answer for any other cause (the
codes a RECORD Need can answer are LIMIT for quota/size, INVALID, UNAVAILABLE for a store fault, TIMEOUT for the
deadline; DENIED only for `Refused`). So a plugin that needs kept, sealed records (e.g. DCR in an auth plugin)
probes once at `open` with `Record::GetSealed { key: <any> }`: DENIED = this deployment can never keep sealed
records (no `store:` or no `auth.signing_key`): refuse the config (BUSBAR-3120 style, naming both keys); OK (found or
not) = available; UNAVAILABLE or TIMEOUT = transient (the store is down now): do not refuse, retry on use. A plain
RECORD Need cannot tell a store-less config apart (it succeeds on the process table). The plugin never holds the key. Plugin side: `need::Record::GetSealed { key }`,
`Record::PutSealed { key, value, ttl_s }`, `Record::ClaimSealed { key, value, ttl_s }` (new variants; answers as
`Get`/`Put`/`Claim`: `RecordOut::Value`/`Done`/`Won`). Host side: `RecordNeed::{GetSealed, PutSealed, ClaimSealed}`,
`PluginRecords::{get_sealed, put_sealed, claim_sealed}` (default `RecordsDenied::Refused`). In the `mechanism!` block, as **core
2.1**: `CORE_MINOR` moves 0 to 1 and the generic section gains exactly two changed lines (REC_SEALED and
`BBC_GENERIC_CORE_MINOR`), so GENERIC_FP moves to the 2.1 fingerprint `0xf437a64c212d7a55`, pinned on abi.pin's
`generic.minor 1` revision line, while the frozen `generic 2 0xb80fd7004d6ec6ba` line and the released
`pins/core.pin` `2.0` line stay: a 2.0 image keeps loading, a 2.1 image stamps the 2.1 fingerprint
(`tests/abi_1_6_0_growth.rs`).

`need::op::CREDENTIAL` (12) is plane-only. The flags select `credential::MINT` (1) or
`credential::REVOKE` (2). An async Need carries the argument in arg0, with args 1 through 3
empty and `a`, `b`, `secret` and `trust` zero. It answers `DENIED` because the callback has
no bound request. A serving plane calls `credential_mint` or `credential_revoke` from
`busbar_ports::codec::plane` and reads each result with `decode_credential_answer`.
Core takes the verified authority and instance from the admitted unit and checks the instance
against `delegated_mint.instances`.

## The interface move: one line per row
Rows 4 (`F_NAMED_UNIT`), 6 (`member_set`), 12 (`FB_ATOMIC_COMMIT`) and 18 (`TAKEN`) are in the sections above.
- Row 2, run usage: the usage-observation intents and answers leave (`OBS_SCOPE` .. `OBS_REQUIRE`, 0x013B..=0x0145 on
  `plane::RETIRED_TAGS`; `ObsScopeRec`, `ObsScopeAns`, `ObserveRec`, `ObsReceipt` deleted; `P_OBSERVED` 0x40_0000
  stays a name only, never set). New `RUN_USAGE` 0x0201: nested `WK_REF` (the run id its WORK_OPEN answered) then
  `RU_EVIDENCE` 0x0203 (32 bytes); the USAGE rows of that answer are the run's final usage, at most one per answer,
  only from the image that opened the work. Every WORK_OPEN states `WK_LIFETIME` 0x0204 (U32Rec, 1..=
  `RUN_LIFETIME_MAX_S`, 2,592,000 s); missing, 0 or larger is FAULT BadRecords, logged as BUSBAR-7116. A retired
  number stated is refused, logged as BUSBAR-7115.
- Row 3: the section keys `POOL_MEMBER_NAME_KEY` and `POOL_MEMBER_MODEL_KEY` leave `busbar_contract::section`; a plane
  that used them keeps its own.
- Row 5: `RefusalCode` (with `ChallengeExhausted`, `UnsentAuthFailed`) is `busbar_contract::caps::RefusalCode`, values
  unchanged; `busbar_contract::plane::codes` no longer exports it.
- Row 7: the conformance kit's `shapes.tsv` header names its first column `protocol` (was `dialect`).
- Row 8: host signing leaves the plane kind: `SIGN` 0x011F, `SIGNED` 0x0120, `SG_PROTECTED` 0x012A, `SG_SIGNATURE`
  0x012B are on `plane::RETIRED_TAGS`; `SignRec`, `SignedRec` and the `SIGN_JWS_*` flags are deleted; `P_SIGNED`
  0x8000 stays a name only. A plane stating one is refused (BUSBAR-7115).
- Row 9, held push target: describe `D_HELD_PUSH` 0x01CE (empty, at most once; SDK `plane::held_push(d)`); call record
  `PUSH_TARGET` 0x0200 (`PushTargetRec { check, flags, ttl_s }`, flags 0 = SET or `PT_DELETE` 1, nested `PUSH_REF` =
  the task); core answers in the `P_PUSH` 0x8000_0000 piece with `PushAns { check, status }` (+ the target's reference
  after a SET). Without `D_HELD_PUSH` a PUSH_TARGET or held PUSH is answered R_UNSUPPORTED.
- Row 10 (superseded by SDK rc.2): the plane's usage-class flags left with its money records. A plane states
  its ledger things with the generic `D_LEDGER` item, and every thing may stay unpriced: it is recorded, billed
  nothing and never refuses a configuration.
- Row 11: `USAGE_UNREAD` 0x0202, one reason byte `UR_UNREADABLE` 1 or `UR_TRUNCATED` 2 (any other is FAULT
  BadRecords), at most once per answer: the one form of "this usage could not be read".
- Row 14: the FFI `Call` record is 72 bytes, the pair mask `pairs` last (bit i: blob i is a pair list the host built);
  Rust reads pairs only through `Args::pairs`, C through `bb_call_pairs`, and an unmarked blob is never read as pairs.
  Moves CORE_FP.
- Row 15: describe `D_PROTOCOL_CALLER_CARRIER` 0x01CD: `CarrierRec` + TEXT protocol word + `DC_FIELD` + `DC_SCHEME`?,
  at most `CALLER_CARRIERS_PER_PROTOCOL` (4) per word, in preference order; SDK
  `plane::protocol_caller_carrier(d, word, field, scheme)`. Absent: no protocol of the plane can be a Caller source.
- Row 16 (doc text only, not hashed): a running USAGE report is cumulative and never lower than the previous one for
  the same (class, source); `PROJECT_FIELD` states each declared name at most once per answer, and one `CONTENT` (or
  one CONVERSATION) document of at most 4 MiB per answer.
- Row 19: the contract trait `LendCredential` leaves `busbar-contract` with its one core impl; no plugin implemented it.
- Row 20: usage sources `SRC_ESTIMATED` 2 and `SRC_FLOOR` 3 leave (on `plane::RETIRED_VALUES`, never reused):
  `SRC_REPORTED` is the one source; a USAGE stating 2 or 3 is refused (BUSBAR-7115); EXPECT's `source` must be 0.
  Usage a plane cannot read is stated with `USAGE_UNREAD`, never estimated.

## Loader acceptance (`crates/plugin-loader/src/adapters/plane.rs` `decode_describe`)
Accepted and kept on `PlaneDescribe`: D_ROOT_TERM (`root_term`), D_ADOPTS_ROOT (`adopts_roots`), D_ROUTE_CALLER
(`route_callers`), D_WANT_KEY (`want_keys`), D_FACT_KEY (`fact_keys`), D_REFUSAL_ENVELOPE (`refusal_envelope_routes`),
D_PROJECT_KEY (`project_keys`), D_CONTENT_TYPE (`content_type`), D_LEGACY_CLASS (`legacy_classes`), D_GROUP_PATH
(`group_paths`), D_ROUTE_SPAN (`route_spans`), D_RETAIN_MAX (`retain_max`), D_ROUTE_CHARGES (`route_charges`), D_MOUNT (`mount`), D_UNIT_SUM (`unit_sums`). A route with `RouteRec.auth == 0` loads when it states D_ROUTE_CALLER: the loader sets its mask to
the class's equivalent (HOLDER → PRINCIPAL, or OPERATOR on a ROUTE_ADMIN route; ANYONE → OPTIONAL; SIGNED →
PRINCIPAL: the bound auth instances yield the principal a unit is billed to; core's own signed-ingress verifier is
not this class) and core reads that mask. A route stating both may hold only its class's bits (HOLDER: PRINCIPAL|TICKET|OPERATOR; ANYONE: OPTIONAL|PUBLIC;
SIGNED: PRINCIPAL|SIGNED_INGRESS). A describe stating any tag on `plane::RETIRED_TAGS` is refused `describe.retired`.
Of the new call records, plane answers may carry I_ISSUE_FOR_RESOURCE, T_PROTOCOL, PROJECT_FIELD and CONTENT;
core writes CAT_MEMBER and RF_CONNECT_URL into the plane's `render` input.

## SDK helpers (no interface number, no FP move)
- `vocab::route1::caller_mask(class, flags) -> u32` (the one class→mask rule, used by the loader) and
  `vocab::route1::write_route(out, &RouteRec, path, &RouteAdmissionRec, walk_kind, caller_class, Has) ->
  Result<(), WriteFault>` (DESIGN-REFINE R6): writes D_ROUTE (auth 0) + D_ROUTE_ADMISSION + D_ROUTE_CALLER after
  `route1::check` accepts the route under its class's mask. `WriteFault { Rule(RouteFault), Caller, Full }`.
- Feature `json` (R7): `json::is_document(&[u8]) -> bool` over `busbar_json::parse_foreign`, duplicate keys refused.
- Feature `memio` (R8): `busbar_plugin_abi::memio::{exec, labels, output, records, reference}` (re-exports `MemIo`, `MemExec`, `MemLabels`,
  `MemStream`, `MemTimer`, `Flushed`, `Ran`, `Ended`, `Shape`, `Output`). It pulls `hyper` (optional, only via
  `memio`; never in `default` or `host`).
- Ports (R9): `busbar_ports::transport::{DeclaredScheme, TransportDeclares}`; `TransportPort::{schemes,
  upgrade_words, messages, owned_head}` (default empty; the loader's adapter answers them from
  `codec::transport::decode_declares`, judged at open).

## Core 2.2: host crypto for legacy database logins (owner, rc1 stage 2)

Three host algorithms, so a plugin's Oracle O5LOGON login runs on the Engine's crypto (the validated module
in a FIPS build): `alg::PBKDF2_HMAC_SHA512` (33), `alg::AES_CBC_ENCRYPT` (100) and `alg::AES_CBC_DECRYPT`
(101), carried by the existing `crypto` entry. The generic section gains their three `BBC_GENERIC_ALG_*` lines
and moves `BBC_GENERIC_CORE_MINOR` to 2; with those taken back it is the core 2.1 section byte for byte.
`abi.pin` adds the revision line `generic.minor 2 0xc6e4ff8cd1b32340` after `generic.minor 1 0xf437a64c212d7a55`;
the frozen `generic 2` line and `abi.frozen` are unchanged. Stamping follows use: only an image built with the
SDK feature `core-2-2` stamps 2.2; every other image stamps 2.1, and a 2.2 Engine admits both (a dev Engine
admits the 2.1 line it still stamps; an Engine built for release admits the lines in `pins/core.pin`). See
`docs/plugins.md`, "Cryptography in plugins".
