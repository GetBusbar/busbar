# Plugin interface 1.6 growth: frozen names, numbers and shapes

Every 1.6 interface item added by the boundary extraction, with its number, shape and meaning. Phase 1 adds
them beside the old items (additive); phase 2 retires the old items onto each kind's `retired` list, where their
numbers stay reserved for ever. Nothing here is renamed or renumbered. Numbers lie inside their kind's range
(call records 0x0100..=0x017F / 0x0200..=0x3FFF; describe 0x0180..=0x01FF / 0x4000..=0x4FFF; FACT keys per kind).
The source of truth is `crates/busbar-plugin-abi/src/kinds/*.rs`; this page is the plugin author's map of it.

## Phases
- Versions: no contract line is released yet (`versions.rs`: every `*_MINOR` is 0 "until a contract's first line
  is cut at a qa promotion"), so neither phase moves a version number: each phase moves the touched kinds' FP, and
  `ci/abi.pin` moves with it (the owner re-signs it before qa). Every plugin rebuilds on the new FP.
- **Phase 1 (grow, additive):** every NEW item below lands; old items stay and keep working.
- **Phase 2 (retire, end of the boundary work):** every RETIRED item leaves its block; a retired tag goes on its
  kind's `retired {}` list (number reserved forever, D9); a retired non-tag number (const value, FACT key) goes on
  the kind's new `RETIRED_VALUES: &[(&str, u32)]` list (extras, not in FP). The loader refuses a describe that
  states a retired describe tag (DescribeInvalid). View layout changes (marked **P2-LAYOUT**) land only in phase 2
  (plane, auth, hook views).
- Consumers: write against phase-1 names now; switch off retired names before phase 2.

---

## Plane (kind 6)

### Describe items (new)
| Name | Num | Shape | Meaning |
|---|---|---|---|
| `D_ROOT_TERM` | 0x019E | TEXT `[a-z][a-z0-9_]{0,31}` | The ONE root config key this plane owns (D1). Exactly one per image (phase 2: required; phase 1: optional). Core hands the whole `<term>:` block to the plane opaque. Terms: llm `pools`, mcp `tools`, a2a `agents`, decisions `decisions`, streaming `streams`. Two admitted images with one term = DescribeInvalid at registry add. |
| `D_ADOPTS_ROOT` | 0x019F | nested: `AR_FROM` TEXT, `AR_INTO` TEXT | A legacy 1.5.5 root key (dotted path, e.g. `models`, `limits.default_max_tokens`) that migrate moves to `<term>.<AR_INTO>` (dotted path inside the block). Repeatable, ≤ 32. Collision with an existing key in the block = migrate renames the existing one and reports (E16). |
| `AR_FROM` | 0x01A0 | TEXT ≤ 128 | nested in D_ADOPTS_ROOT only |
| `AR_INTO` | 0x01A1 | TEXT ≤ 128 | nested in D_ADOPTS_ROOT only |
| `D_ROUTE_CALLER` | 0x01A2 | Pod `RouteCallerRec { route: u32, class: u32 }`, no tail | The caller class of one D_ROUTE id (D6). class = `CALLER_HOLDER` 1 (a credential holder, verified by the route's bound auth instances or the core chain; includes core-issued credentials) / `CALLER_ANYONE` 2 (verified if a credential is presented, else the `anonymous` principal) / `CALLER_SIGNED` 3 (a signed sender: not served until `<term>.routes.<id>.auth_instances` binds it; core verifies before the plane sees a byte). Exactly one per route (phase 2 required; phase 1: absent = derived from the old AUTH_* mask: PRINCIPAL/TICKET/OPERATOR→HOLDER, OPTIONAL/PUBLIC→ANYONE, SIGNED_INGRESS→SIGNED). ROUTE_ADMIN routes state HOLDER (core runs the admin chain because of ROUTE_ADMIN). |
| `D_WANT_KEY` | 0x01A3 | TEXT `[a-z][a-z0-9_.]{0,63}` | A capacity name this plane may state in `W_NEEDS` (e.g. llm `context_window`). Core compares it with the member's tag `capacity.<name>` (decimal). ≤ 32. |
| `D_FACT_KEY` | 0x01A4 | Pod `KeyDeclRec { key: u32, flags: u32 }` + TEXT name `[a-z][a-z0-9_.]{0,63}` | Declares a plane fact key in 0x300..=0x3FF with its text name. flags: `FK_TEXT` 1 (value is FACT_TEXT, else FACT u64), `FK_LABEL` 2 (core may copy it, opaque, into audit/usage/export attributes `attr.<name>`). Replaces F_MODEL, F_TASK_ID, F_TOOL. ≤ 64. |
| `D_REFUSAL_ENVELOPE` | 0x01A5 | Pod `RouteHeaderRec { route, _r: 0 }`, no tail | Core renders EVERY refusal on this route (incl. pre-plane authn/authz/budget refusals) through the plane's `render(RENDER_REFUSAL)`; core adds the bound auth instance's challenge header itself. Absent = core's neutral envelope (no JSON-RPC or other protocol in core). ≤ 1 per route. |
| `D_PROJECT_KEY` | 0x01A6 | TEXT `[a-z][a-z0-9_.]{0,63}` | A request projection key the plane may state as `PROJECT_FIELD` (replaces the PJ_* chat keys). ≤ 64. |
| `D_CONTENT_TYPE` | 0x01A7 | TEXT `[a-z0-9][a-z0-9.+-]{0,63}` | The name of the content document this plane states as `CONTENT` and accepts in `rewrite` (replaces the generic CONVERSATION v1 schema). ≤ 1. |
| `D_LEGACY_CLASS` | 0x01A8 | nested: `LG_FROM` 0x01A9 TEXT `[A-Za-z0-9._-]{1,64}`, `LG_CLASS` 0x01AA TEXT (a D_USAGE_CLASS of this image) | (DESIGN-REVIEW E01-C4) A 1.5.5 column, rate-card field or API member name and the class it now is; migrate (E16) reads only this map. ≤ 64, LG_FROM unique. An unqualified 1.5.5 lane belongs to the one plane that declares any; two such planes refused at registry add (E17). |
| `D_GROUP_PATH` | 0x4003 | TEXT RFC 6901 pointer, `*`-final, no earlier `*` | (E01-C11) Where this plane's member groups sit; core applies its group settings (breaker, on_exhausted, affinity, gates, tier) there and holds no group key literal. ≤ 4, no duplicate or ancestor overlap. |
| `D_ROUTE_SPAN` | 0x01AB | Pod `RouteHeaderRec { route, _r: 0 }` + TEXT name `[a-z][a-z0-9_]{0,31}` | (DESIGN-REFINE section 14, R26) The entry span core opens around an arrival on that route (`docs/observability.md:305-309`: the name is plane-stated data). Core builds one callsite per stated name at bind, with no field (the route pattern's placeholders are not the span's), and reads no word of it. ≤ 1 per route; the route must be a declared D_ROUTE; `forward` / `forward_once` (core's own spans) are DescribeInvalid. Absent: core's `forward` alone. Loader: `PlaneDescribe.route_spans` (field `describe.route_span`). |
| `D_RETAIN_MAX` | 0x01AC | Pod `U64Rec`, 1..=u64::MAX | (PS-8) How many records stored with the STORE flag `LK_RETAIN` (8; never with `LK_CHAIN`) core keeps for one instance of this plane, across every caller scope; a retained STORE past the bound deletes the oldest-written one's plain record in the same commit (kernel `plugin_records/retain.rs`). The plane states its documented number (plane-a2a: 4,096 finished tasks). ≤ 1. Absent: an `LK_RETAIN` STORE is P_STORE_FAILED. Loader: `PlaneDescribe.retain_max` (field `describe.retain_max`). |
| `D_ROUTE_CHARGES` | 0x01AD | route id (u32 LE), then each name as one length byte + text | (DESIGN-REFINE MONEY-DECLARED-UNITS) The money units the route may charge: a subset of this image's D_USAGE_CLASS names (the per-request fee is one, so no new vocabulary). Valid only on a MONEY_UNIT route; ≤ 1 per route; every name declared, none twice (`vocab::route1::charges`, else DescribeInvalid `describe.route_charges`). Absent: the route charges every declared class (fails closed). Present with no name: a counted unit: grant, rate limits, in-flight and audit run; no price check, no budget refusal; its fee is refunded at its end and any count it reports is dropped as undeclared, so it settles at exactly nothing. Core reads only the route's record (`RouteRecord.charges`) and names no route, plane or class. Loader: `PlaneDescribe.route_charges`. |
| `D_MOUNT` | 0x01AE | TEXT 2..=128: `/` then `/`-separated segments of `[A-Za-z0-9._~-]`, none empty, `.` or `..`, no trailing `/` | (D6) The plane's mount: the path below core's `public_url` at which the instance is one protected resource. Core binds every route of the instance to the RFC 8707 resource indicator `<public_url><mount>` unless the operator wrote the instance's audience, and writes it for `{mount}` in a bound auth instance's `D_CHALLENGE`. No `public_url`: a route that reads a caller's credential is not mounted (never served unbound). A route challenge (D_ROUTE_CHALLENGE) naming another resource refuses the instance. Core serves the resource's RFC 9728 protected-resource metadata document itself, public, at `/.well-known/oauth-protected-resource<mount>` (`resource` = the bound audience; `authorization_servers` = core's issuer where a credential route's chain names `keys`; `bearer_methods_supported` = `["header"]`), and a credential route whose plane states no challenge is answered 401 with `Bearer resource_metadata="<public_url>/.well-known/oauth-protected-resource<mount>"`: the plane states neither the document route nor a challenge (a plane route on that path stays the plane's). The same holds for an operator-written audience under `public_url`. ≤ 1. Absent: the plane states no resource. Loader: `PlaneDescribe.mount` (field `describe.mount`). |
| `D_HEAD_SPAN` | 0x01AF | nested: `HS_FIELD` 0x01B0 TEXT `[a-z0-9-]{1,128}`, `HS_PREFIX`? 0x01B1 TEXT 1..=128 bytes, `HS_SPAN`? 0x01B2 TEXT `[a-z][a-z0-9_]{0,31}`, `HS_ROUTE`+ 0x01B3 Pod `HeadRouteRec { route: u32, own: u32 }` | (OBS-HEADER-ENTRY) One head-field rule of the entry-span choice: the entry is chosen by head fields first, then the path (`docs/observability.md`, the request path's spans). Core reads the rules stated for an arrival's route in describe order; the first whose field the arrival carries (its first value starting with `HS_PREFIX`; absent = any value) decides: `HS_SPAN` (absent = no entry span), or where that route's `own` = 1 the route's own `D_ROUTE_SPAN`. No rule deciding, the route's `D_ROUTE_SPAN`. A rule's span records no field. Core reads no word of a field, prefix or name. ≤ 64; each `HS_ROUTE` a declared D_ROUTE, once per rule, `own` 0 or 1; `forward` / `forward_once` are DescribeInvalid. Absent: each route's `D_ROUTE_SPAN` alone. Loader: `PlaneDescribe.head_spans` (field `describe.head_span`). |

### Call records (new)
| Name | Num | Shape | Meaning |
|---|---|---|---|
| `I_ISSUE_FOR_RESOURCE` | 0x0154 | Pod `IssueRec { check: u32, flags: u32, ttl_s: u64 }` + nested `IR_RESOURCE`, `IR_RECORD`? | "Core, issue a single-use (flags `ISSUE_ONCE` 1) or reusable credential for the verified caller, good only for this resource." Core mints, seals, stores (replaces MINT/MT_*, BA-E8). ttl clamped by core. |
| `I_ISSUED` | 0x0155 | Pod `IssuedRec { check: u32, status: u32, expires_at_s: u64 }` + TEXT credential (status 0) | Core-built answer, delivered as `piece(FROM_CORE, 0, P_ISSUED)`. |
| `IR_RESOURCE` | 0x0156 | TEXT `<kind>:<value>` ≤ 256 | nested: the resource (a plane-declared resource kind and value). A request presenting the credential is admitted only to a route whose resource matches. |
| `IR_RECORD` | 0x0157 | BYTES ≤ `MAX_ISSUED_RECORD` (65_536) | nested: stored with the credential, handed back once as `PlaneReq.issued_record` (phase 1: `ticket_record`). |
| `CAT_MEMBER` | 0x0158 | TEXT | `render(RENDER_CATALOG)` input: one granted member of the route's walk kind (replaces CAT_MODEL). |
| `T_PROTOCOL` | 0x0159 | TEXT `[a-z][a-z0-9.+-]{0,31}` | Optional, right after UP_CARRIER / in UP_NEW's nested records: the protocol word; core picks the client transport whose `D_PROTOCOL` equals it (carrier must then be CARRIER_DEFAULT). Replaces CARRIER_GRPC / CARRIER_WEBSOCKET. |
| `RF_CONNECT_URL` | 0x015A | TEXT absolute URL ≤ 2048 | Follows a REFUSAL with code `R_CONNECT_REQUIRED` (P_ERROR / P_EXHAUSTED bytes): the opaque core URL where the caller consents to the upstream connection (D7). The plane only renders it. Replaces CONNECT/CONNECT_ANS. |
| `PROJECT_FIELD` | 0x015B | pair shape: TEXT key (a D_PROJECT_KEY) → TEXT value ≤ 1024 | `request` answer under RQ_PROJECT: one projection field for hooks. |
| `CONTENT` | 0x015C | BYTES ≤ 4 MiB | `request` answer under RQ_PROJECT: the content document of type D_CONTENT_TYPE (replaces CONVERSATION). `rewrite`'s argument is the same type. |

### Consts (new)
- PlaneReq / routes: `CALLER_HOLDER: u32 = 1`, `CALLER_ANYONE: u32 = 2`, `CALLER_SIGNED: u32 = 3`.
- `ISSUE_ONCE: u32 = 1`, `MAX_ISSUED_RECORD: u64 = 65_536`, `P_ISSUED: u32 = 0x400_0000`.
- `FK_TEXT: u32 = 1`, `FK_LABEL: u32 = 2`. Plane fact key range `FACT_KEY_FIRST: u32 = 0x300`, `FACT_KEY_LAST: u32 = 0x3FF`.
- Wants (FACT keys, 0x100 space): `W_MEMBER: u32 = 0x106` (FACT_TEXT: the member of the route's walk kind the request names; replaces W_MODEL), `W_NEEDS: u32 = 0x107` (FACT_TEXT `<want-key>=<decimal u64>`, repeatable: the member must carry tag `capacity.<want-key>` ≥ value; with FORWARD = initial need; in an ATTEMPT(FC_RETRY_ELSEWHERE) answer = the raised need for later members; replaces W_MAX_TOKENS and the context-window logic), `W_STICKY: u32 = 0x108` (FACT_TEXT ≤ 256: the sticky-routing key, under RQ_AFFINITY; replaces W_AFFINITY).
- Failure classes: `FC_RETRY_ELSEWHERE: u32 = 11` (this member cannot serve this request; another may, possibly with W_NEEDS), `FC_MEMBER_DOWN: u32 = 12` (the member is unusable for every request until its breaker recovers; replaces BILLING). `FC_CLIENT` (1) is the plan's FC_CLIENT_FAULT (no new number; CONTENT_POLICY maps to it).
- Units: `UNIT_COUNT` is the unit of every counted class (token classes included); the class text is the unit word core prices (D3).
- Carriers (E01-C12): kept core carriers DEFAULT 0, `CARRIER_DATAGRAM: u32 = 4` (new name of number 4; `CARRIER_RTC` stays as an alias until phase 2), STDIO 5. `CARRIER_HTTP` 1 retires in phase 2 with 2 and 3: a plane states `T_PROTOCOL` with CARRIER_DEFAULT.
- Target.flags (DESIGN-REFINE section 13): `TGT_CALLER_OWNED: u32 = 2` beside `TGT_SIGHT` 1: core set it because this attempt presents the caller's own credential (upstream credentials passthrough, or an outbound binding in caller mode).

### P2-LAYOUT (plane)
```
PlaneReq { route: u32, flags: u32, method, path, query, headers, identity, request_id: u64, carrier: u64,
           work, issued_record }                         // `auth`, `_r` removed; ticket_record -> issued_record
Target   { attempt: u32, flags: u32, member: Str, provider: Str, member_settings: Str, base_path: Str,
           params: Slice<Pair>, admission: Bytes }       // member = old `upstream`; provider = providers-library
                                                         // entry name (D2, "" for an inline registration);
                                                         // member_settings = old `provider` JSON (plane-owned keys)
                                                         // `dialect`, `model` removed
RouteRec.auth: reserved, must be 0 (caller class is D_ROUTE_CALLER)
```

### Retired in phase 2 (plane)
Tags: `CAT_MODEL` 0x0115, `MINT` 0x011D, `MINTED` 0x011E, `CONNECT` 0x0121, `CONNECT_ANS` 0x0122, `MT_SCOPE` 0x0126,
`MT_AUDIENCE` 0x0127, `CN_UPSTREAM` 0x0128, `CN_RETURN_TO` 0x0129, `MT_PREFIX` 0x014F, `MT_RECORD` 0x0150,
`D_DIALECT` 0x0181, `D_DIALECT_AUTH` 0x0186, `DA_KEY_HEADER` 0x0187, `DA_OWN_HEADER` 0x0188, `DA_PASSTHROUGH_HEADER`
0x0189, `DA_FAMILY` 0x018A, `DA_SIGN_SERVICE` 0x018B, `DA_REGION_AFTER` 0x018C, `DA_REGION_DEFAULT` 0x018D,
`D_ROUTE_CRED_HEADER` 0x018E, `D_ROUTE_CHALLENGE` 0x019B, `RESOURCE_DIALECT` 0x016E, `RESOURCE_MODEL` 0x016F,
`RESOURCE_POOL` 0x0172; plus the long-retired 0x0107..=0x0109 now listed.
Values: `AUTH_PRINCIPAL` 1, `AUTH_OPTIONAL` 2, `AUTH_PUBLIC` 4, `AUTH_TICKET` 8, `AUTH_SIGNED_INGRESS` 16,
`AUTH_OPERATOR` 32, `MINT_ONCE`, `MAX_TICKET_RECORD`, `P_MINTED` 0x4000, `P_CONNECT` 0x1_0000, `CONNECT_BEGIN/STATUS/
REVOKE`, `CONN_*`, `CARRIER_GRPC` 2, `CARRIER_WEBSOCKET` 3, `UNIT_TOKENS` 2, `W_MODEL` 0x100, `W_MAX_TOKENS` 0x103,
`CARRIER_HTTP` 1, `CARRIER_RTC` (name only; number 4 stays as CARRIER_DATAGRAM), `W_AFFINITY` 0x105, `F_MODEL` 0x200, `F_TASK_ID` 0x206, `F_TOOL` 0x207, `FC_CONTEXT_LENGTH` 4, `FC_BILLING` 5,
`FC_CONTENT_POLICY` 10, `PRESENT_HEADER`/`PRESENT_SIGN` words, `USES_CONVERSATION`.
Reworded (kept): `D_ATTEMPT_CLASS`, `D_ROUTE_RESOURCES`, `FB_ATTEMPT_USAGE`, `FB_PREPARED_ESTIMATES` (no plugin
names; kind terms only); `D_PROVIDER_SCHEMA` = "the plane-owned keys of a providers-library entry".

### busbar-contract/src/abi (plane slice)
PlaneSnapshot fields `audience`, `resource_metadata`, `resource_facts` and the tail's `caller_credential_refusal`
are retired in phase 2 (BA-E1..E3); core takes the audience from `<term>.routes.<id>` (D6) and resource metadata
from auth config (BA-B1). New PlaneSnapshot fields (phase 1): `root_term: String`, `adopts_roots: Vec<(String,
String)>`, `route_callers: Vec<(u32, u32)>`, `want_keys: Vec<String>`, `fact_keys: Vec<(u32, u32, String)>`,
`refusal_envelope_routes: Vec<u32>`, `project_keys: Vec<String>`, `content_type: Option<String>`.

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

### Call records (new)
| Name | Num | Shape | Meaning |
|---|---|---|---|
| `V_METHOD` | 0x0119 | TEXT | VERIFY input (record form; phase-2 AuthReq carries it as a field) |
| `V_URL` | 0x011A | TEXT absolute URL | VERIFY input: scheme://authority/path?query as the client addressed it (proofs that bind the URL) |
| `V_FIELD` | 0x011B | pair shape name → value | VERIFY input: every presented carrier declared by this instance, proof fields included, and nothing else |

### FACT keys (new; verdict facts in a `verify` answer)
- `VF_AUDIENCE: u32 = 0x105` (FACT_TEXT ≤ 512): the opaque audience the credential is bound to; core compares it with the route's configured audience (D6). Absent = unbound; a route with a configured audience then refuses.
- `VF_BOUND: u32 = 0x106` (FACT 1): the credential is sender-constrained and its proof (a CF_PROOF carrier) verified. Absent on a sender-constrained credential = the plugin refused (core never parses `cnf`).
- `VF_LIVE_UNTIL: u32 = 0x107` (FACT seconds since epoch): the verdict stands until then; a session outliving it is re-verified or closed by core.

### Consts (new)
`CF_HEADER: u32 = 1`, `CF_QUERY: u32 = 2`, `CF_COOKIE: u32 = 3`, `CF_PROOF: u32 = 1`, `SP_WELL_KNOWN: u32 = 1`.

### P2-LAYOUT (auth)
```
AuthReq { flags: u32, _r: u32, method: Str, url: Str, fields: Slice<Pair>, peer: Str, tls_peer_cert: Bytes,
          body: Bytes, issued: Bytes, now_s: u64 }   // path/query/authority -> url; headers -> fields (declared
                                                     // carriers present + the signed-head fields a style needs,
                                                     // listed by D_CARRIER with CF_PROOF)
```

### Retired in phase 2 (auth)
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
| `C_TAG_PAIR` | 0x010D | pair shape key → value | one opaque member tag (`capacity.<name>`, `tier`, ...) |
| `P_FIELD` | 0x0115 | pair shape | view: one plane projection field (PROJECT_FIELD copied) |
| `CONTENT` | 0x0116 | BYTES | view: the plane's content document (only with FB_WANTS_PROMPT); REWRITE's body is the same type |

`C_PROVIDER` (0x0102) = the providers-library entry name (D2), reworded. `C_COST_TERM` (0x0104) is the plan's
`C_COST_CLASS` (price per declared class; no new number).

### FACT keys (new)
`S_CONTENT_TYPE: u32 = 0x116` (FACT_TEXT: the plane's D_CONTENT_TYPE), `S_STAGE_MEMBER: u32 = 0x117`
(FACT_TEXT, replaces S_STAGE_MODEL), `S_GROUP: u32 = 0x118` (FACT_TEXT: the member group the request walks,
replaces S_POOL). **`S_PLANE` (0x119) is WITHDRAWN** (E01-C7): it is in `hook::RETIRED_VALUES` now; a hook reads
content by `S_CONTENT_TYPE` only; `S_INGRESS_PROTOCOL` retires with no replacement.

### P2-LAYOUT (hook)
`CandidateRec` loses `context_max` and `cost_per_mtok_micros` (capacity is a C_TAG_PAIR; price is C_COST_TERM).

### Retired in phase 2 (hook)
Tags `C_MODEL` 0x0101, `B_POOL` 0x010B. Values `S_POOL` 0x10F, `S_INGRESS_PROTOCOL` 0x110, `S_STAGE_MODEL` 0x115,
`C_HAS_CONTEXT_MAX` 8, `C_HAS_COST` 16, `USES_CONVERSATION`. Generic `CONVERSATION` (records 0x0030, vocab
`conversation1`) and the PJ_* chat keys leave the interface.

---

## Export (kind 5)
- Describe item `D_SCOPES_PATH = 0x4001` (TEXT: an RFC 6901 config pointer): core writes the pull scopes its
  metric producers declare there before `check` and `open`, a JSON array of `{"scope": n, "path": "/.."}` in scope
  order (today the recorder's general registry at `/metrics` and the hook families at `/metrics/hooks`,
  `busbar_ports::export::PRODUCER_SCOPES`). An image stating it serves exactly those scopes, mounted by core, and
  `render` is handed their ids: it states no D_SCOPE and names no scope id or path. At most once, only with
  M_RENDER, never beside D_SCOPE (DescribeInvalid); the operator may not write that position. SDK:
  `Describe::scopes_path(pointer)`. D_SCOPE stays for an image that serves its own fixed scopes.
- Need (generic, `need.rs`): `APPEND: u32 = 10` — append the given bytes to the file destination granted to this
  instance (`{"$dest": n}`); core owns path, rotation and pruning by its own policy. Replaces D_DEST_PATH's
  rotation semantics (the APPEND answer record stays).
- Record fields (`busbar-contract/src/export_stream.rs`): `attr.<key>` (one per FK_LABEL fact, opaque key/value) and
  `usage.<class>` (count per declared class). The `fields:` projection selects them by these text forms.
- Retired in phase 2: `STREAM_PROMPTS` 7, `STREAM_COMPLETIONS` 8 (values); the fields Model, TokensIn, TokensOut,
  Messages, FinishReason; `D_DEST_PATH` 0x4000 rotate/keep keys (path only).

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
- Retired in phase 2: `R0_KEY` 1, `R0_USAGE` 5, `R0_METERING` 6 column-order documentation (the values stay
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

Added 19 Nov (SPEED-MEMLEAD, DONE 5 "memory meets or beats v1.5.5"; additive, nothing renamed or renumbered):
| Name | Num | Shape | Meaning |
|---|---|---|---|
| `D_IDLE` | 0x0187 | empty, ≤ 1 | The transport takes the idle notice. Core sends `E_IDLE` to no image that does not state it (an older image is never sent what it does not know). Loader: `TransportDeclares.idle`, `TransportPort::idle_notice()` (default false). |
| `E_IDLE` | const `u32 = 256` | emit piece: stream 0, arg 0, credit 0, no entry, alone in the set | The idle notice (ROLE_SERVER sessions): core's housekeeping tick (`advanced.usage_flush_interval_ms`, the listener's `ReadHolders` tick) found the session with no stream open and no byte read since the tick before. The transport lets go, wiped, of what it keeps between messages (parse and write buffers; transport-http: hyper's HTTP/1.1 connection state) and makes it again when bytes next arrive; protocol state that must persist (HTTP/2 settings, HPACK tables) is kept. At most once per idle spell. Answer: no record but METRIC, else FAULT BadRecords; the session stays open. SDK mirror: `memio::records::piece::IDLE`. |

## Need classes
`need::egress::PROVIDER` (1) stays: the class of a providers-library dial (D2); doc names no plane.

`need::op::CHILD: u32 = 11` (DESIGN-REFINE section 23, card R44) — a generic core service: run the one child
request this instance's configuration grants (`hooks.<name>.child_dispatch`, core's key, never the hook's
settings). NeedRec: `flags` = 0, `a` = `b` = `secret` = `trust` = 0, arg0 = the payload, args 1..=3 empty; any
other field set is INVALID (the plugin names no plane, route, member, credential or URL). Result: `a` = the
child route's status (u16), data0 = the answer body. Statuses: DENIED (no grant, outside a parent unit, parent
has no principal, refused at approval), LIMIT (payload or answer over the grant's bytes, or the spend cap),
TIMEOUT, UNAVAILABLE; a second CHILD in one parent unit answers the first result. Row: hook only. Plugin side:
`need::child(payload)` / `HostExt::child(payload)`, a Need future resolving to `Result<ChildAnswer, NeedErr>`
(`ChildAnswer { status: u16, body: SecureVec }`). Host side: `Need::Child { payload }`, `Needs::child` (a host
that serves no grant answers DENIED). In the `mechanism!` block: moves CORE_FP like APPEND did.

## Loader (plugin-loader adapters)
A describe that states a tag on its kind's `RETIRED_TAGS` is refused `DescribeInvalid` naming the tag (phase 2;
red test `retired_items.rs`: D_ROUTE_CRED_HEADER, CAT_MODEL; and an AUTH_TICKET route mask → refused).

## Loader acceptance (phase 1, `crates/plugin-loader/src/adapters/plane.rs` `decode_describe`)
Accepted and kept on `PlaneDescribe`: D_ROOT_TERM (`root_term`), D_ADOPTS_ROOT (`adopts_roots`), D_ROUTE_CALLER
(`route_callers`), D_WANT_KEY (`want_keys`), D_FACT_KEY (`fact_keys`), D_REFUSAL_ENVELOPE (`refusal_envelope_routes`),
D_PROJECT_KEY (`project_keys`), D_CONTENT_TYPE (`content_type`), D_LEGACY_CLASS (`legacy_classes`), D_GROUP_PATH
(`group_paths`), D_ROUTE_CHARGES (`route_charges`), D_MOUNT (`mount`). A route with `RouteRec.auth == 0` loads when it states D_ROUTE_CALLER: the loader sets its mask to
the class's equivalent (HOLDER → PRINCIPAL, or OPERATOR on a ROUTE_ADMIN route; ANYONE → OPTIONAL; SIGNED →
PRINCIPAL: the bound auth instances yield the principal a unit is billed to; core's own signed-ingress verifier is
not this class) so core keeps reading the mask until its consumers read the class. A route stating both may hold only its class's bits (HOLDER: PRINCIPAL|TICKET|OPERATOR; ANYONE: OPTIONAL|PUBLIC;
SIGNED: PRINCIPAL|SIGNED_INGRESS). A describe stating any tag on `plane::RETIRED_TAGS` is refused `describe.retired`.
New call records (I_ISSUE_FOR_RESOURCE, CAT_MEMBER, T_PROTOCOL, RF_CONNECT_URL, PROJECT_FIELD, CONTENT) are accepted
in plane answers when their core consumers land (they need new `PlaneOut` variants that the kernel must handle).

## SDK helpers (no interface number, no FP move)
- `vocab::route1::caller_mask(class, flags) -> u32` (the one class→mask rule, used by the loader) and
  `vocab::route1::write_route(out, &RouteRec, path, &RouteAdmissionRec, walk_kind, caller_class, Has) ->
  Result<(), WriteFault>` (DESIGN-REFINE R6): writes D_ROUTE (auth 0) + D_ROUTE_ADMISSION + D_ROUTE_CALLER after
  `route1::check` accepts the route under its class's mask. `WriteFault { Rule(RouteFault), Caller, Full }`.
- Feature `json` (R7): `json::is_document(&[u8]) -> bool` over `busbar_json::parse_foreign`, duplicate keys refused.
- Feature `memio` (R8): `busbar_plugin_abi::memio::{exec, labels, output, records, reference}` (moved from
  busbar-transport-http `busbar-kind-transport-hyper` at fdf7e39617; re-exports `MemIo`, `MemExec`, `MemLabels`,
  `MemStream`, `MemTimer`, `Flushed`, `Ran`, `Ended`, `Shape`, `Output`). It pulls `hyper` (optional, only via
  `memio`; never in `default` or `host`).
- Ports (R9): `busbar_ports::transport::{DeclaredScheme, TransportDeclares}`; `TransportPort::{schemes,
  upgrade_words, messages, owned_head}` (default empty; the loader's adapter answers them from
  `codec::transport::decode_declares`, judged at open).
