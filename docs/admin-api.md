# Admin API v1: drive Busbar over HTTP

Everything Busbar knows about itself (its topology, its hooks, its auth posture, its live health, its keys, its limit groups, its metering) is readable and mutable over one authenticated, versioned HTTP surface: **`/api/v1/admin`**. Point `curl`, Terraform, a dashboard, or your own tooling at it and build against a contract that does not move.

---

## Authentication & scopes

Every `/api/v1/admin` request is authenticated by the **`admin_auth:` chain** (by default the built-in static operator admin token module). Present the credential as a bearer token, the only scheme:

```
Authorization: Bearer <token>
```

A missing or wrong credential is `401 unauthorized` (in the same JSON error envelope as every other admin error, with `WWW-Authenticate: Bearer`) on every endpoint.

The 1.5 `x-admin-token` header is not accepted: the admin listener never authenticates from it, whatever the `admin_auth:` chain holds. A request that carries it and no `Authorization` credential is `401 unauthorized` whose message says so: ``the x-admin-token header is no longer accepted, send the token as `Authorization: Bearer <token>` ``. The header's value is never echoed, logged or audited; the admin audit log records the refusal as `admin.retired_header` (`data.header` names the header). A request carrying both is judged on `Authorization` alone. Busbar still withholds `x-admin-token` from every request it forwards to a plane or an upstream, so a secret an old client sends there never leaves the gateway. There is no anonymous admin posture: `admin_auth: []` is refused at boot; external identity providers (SSO/AD, each a `kind: auth` plugin defined under `identity-providers:`) slot into the same chain by name. Admin requests deliberately bypass virtual-key governance: the operator credential manages keys, it is not one.

**Authorization is two scopes** on the authenticated principal, derived from **method + path, never the request body** (a crafted body cannot escalate): `read-only` (reads) and `full` (everything else).

| Scope | May | Notes |
|---|---|---|
| `read-only` | Every `GET`, **plus `POST /config/validate`** (a stateless dry-run: a read in POST clothing, so a read-only CI token can lint configs) **and `POST /plugins/inspect`** (a stateless preview of a candidate plugin tarball: it verifies its signature and returns its manifest/schema without ever installing it) | Satisfied by `full` too |
| `full` | Every mutation: keys (mint + lifecycle), the `groups:` limit tree, hook registration, config apply/reload/rollback, the admin auth chain, cache flush, overlay reset | Satisfies every requirement |

The check is a simple two-level test: `read-only` satisfies every read; every mutation needs `full`. A `max_admin_scope: read-only` ceiling on an identity-provider DEFINITION caps that provider's principals to reads regardless of what `role_bindings` grants. The accepted ceiling tokens are exactly `read-only` and `full`. Anything else (including `none`) fails `--validate`/boot; an OMITTED `max_admin_scope` is the most restrictive default, `read-only`. To deny admin entirely through a provider, grant no `admin_scope` in its `role_bindings`. An unbound role, or a bound role with no `admin_scope`, grants nothing.

The operator admin token holds `full`. Role-carrying principals (external identity providers) get the highest scope their bound roles grant under `auth.role_bindings.<provider>`, capped by that provider's `max_admin_scope:`; unbound roles grant nothing. Insufficient scope is `403 forbidden` with reason `insufficient_scope`: `details.required_scope` names the scope that would have sufficed, and `WWW-Authenticate: Bearer error="insufficient_scope", scope="<required_scope>"` (RFC 6750 §3.1) says the same to a standard client. Unknown HTTP methods fail closed to `full`.

A role may instead (or as well) be granted admin verbs ONE BY ONE with `verbs:` on its binding (1.6.0): `verbs: "*"` is exactly `admin_scope: full`, and `verbs: [get_keys, post_keys]` admits exactly those operations, each whatever scope it needs. Operations are named by the closed verb table's snake-case names (`get_audit`, `post_config_apply`, `verify`, `get_ledger_totals`, …). A verb the list does not name is the same `403 forbidden` an insufficient scope gets. A binding without `verbs:` is governed by its `admin_scope` alone. See [configuration.md](configuration.md).

**When the admin auth plugin cannot recover.** There is no break-glass credential and no second way in. A faulting admin auth plugin recovers by itself through the breaker probe, and meanwhile every admin request answers `503` with `Retry-After`. If it cannot recover, every admin call is refused, `POST /config/reload`, `POST /plugins/reload` and `POST /plugins/{kind}/{name}/reopen` included, so the remedy is on the host: read the audit row and the critical diagnostic in the process log, fix the plugin artefact or the `auth` block, check it with `busbar --validate`, start with `--config-only` (or `config.locked: true`) to ignore a bad stored overlay, and restart. A stopped state does not survive a restart, and the stop stays in the audit log. With one admin auth provider and no host access there is no remedy. The steps are in [Operations](operations.md#when-the-admin-auth-plugin-cannot-recover).

**Mutation rate limits.** Mutations are budgeted per principal in fixed one-minute windows, spent *before* the handler runs (failed attempts count, anti-enumeration):

| Class | Budget | Covers |
|---|---|---|
| config | 10/min | `POST /config/apply`, `PUT /config/settings`, `POST /config/reload`, `POST /config/rollback`, `PUT /admin-auth`, `DELETE /overlay/{section}`, `POST /plugins/reload`, `POST /plugins/rollback`, `POST /restart`, `PUT|DELETE /hooks/{name}/attachments/{target}`, the writes of every named-definition map a running plane declares (PUT, PATCH of its settings and DELETE on /&lt;section&gt;/{name}; served only when such a plane runs), plus `POST /{term}/{name}/approve` and every trust verb a running plane serves (the blast-radius set: each rebuilds and swaps the whole App. A trust verb does not rebuild it, but it reaches an operator-named endpoint on the estate and replaces the recorded observation, which can demote a definition or move a registration into service, so it takes the same 10/min budget rather than the 6x-looser CRUD one) |
| CRUD | 60/min | every other mutation: hooks, keys, groups, cache flush, and the 1.6.0 mutating verbs (`adjust`, `ledger/amend-rate-history`, `ledger/recovery/list`, `ledger/recovery/resolve`, `plane-record-write`, `commit-upgrade`, `chain-break`, `trust/approve`, `trust/revoke`, `plugins/{kind}/{name}/reopen`), **and `/config/validate`** (a dry-run never contends with the config budget) |
| plugin-inspect | 30/min | `POST /plugins/inspect` ONLY. It gets its own dedicated bucket, not the shared CRUD budget (decompressing + parsing an attacker-controlled archive is a heavier, mutation-like cost profile per call than an ordinary CRUD mutation, and a fleet-wide upgrade preview would otherwise burn the same 60/min an operator needs for real mutating work in that window) and not unmetered either, despite being `read-only` scope |

Over-budget is `429 rate_limited` with a **`Retry-After: 60`** header, and the event is audited. Reads are unmetered.

**The static admin token is one shared principal.** Per-principal budgeting is only as isolating as the principal identity, and the built-in static-token admin auth module (the default `admin_auth:` entry, linked into the default build) maps *every* successful static-token authentication, regardless of which holder presented it, to the same constant principal id, `"admin"`. So if you hand the one static token to busbar-ui, your CI, your Terraform, and an operator's `curl`, they all collapse onto that single principal and **share one bucket per class** (10/min config-mutation, 60/min CRUD, 30/min plugin-inspect): a script hammering one of them can 429 the others, and the two are indistinguishable from the response alone. Failed attempts also spend budget (deliberate, anti-enumeration), which sharpens this. If you need per-caller isolation and attribution, don't fan the static token out to multiple automations. Authenticate them through a **role-bound external `kind: auth` module** instead (for example an OIDC or SSO provider; see `admin_auth:` above and `auth.role_bindings.<provider>`). Role-carrying principals from an external module get distinct principal ids and therefore distinct rate buckets.

**The static admin token is single-factor.** It is one shared bearer secret: whoever holds it holds `full` scope, and nothing in the request proves a second factor. Wherever the admin plane is reachable beyond a trusted operator network, authenticate people through a **role-bound external `kind: auth` module** (for example an OIDC or SSO provider, listed in `admin_auth:` and bound with `auth.role_bindings.<provider>`) backed by an identity provider that enforces phishing-resistant MFA (FIDO2/WebAuthn passkeys or hardware security keys), and keep the static token for automation only. Busbar does not enforce MFA itself: it trusts the identity provider's assertion, so the MFA policy lives in the provider.

## Security-sensitive config and queued effects

Named edits, whole-config apply, document pointers (including parent replacement and removal),
overlay reset, rollback and reload share the semantic config transaction policy. A named verb
such as `put_config_settings` permits ordinary configuration edits; it does **not** confer full
operator authority. Changes to authentication chains, role bindings, identity-provider definitions,
credential/secret sources, transport security or plugin trust require a whole `full` grant
(`admin_scope: full` or `verbs: "*"`), capped by the identifying provider. The engine derives this
from the authenticated grant, never from a subject spelling such as `admin`.

Even a full operator cannot raise an identity-provider ceiling through the API, replace an
existing hook's immutable kind/prompt/user grants, or change a protected nonempty admin chain to
an empty one; an empty chain is refused in every case. A chain replacement
must preserve this operator's full access under the proposed chain. These checks compare resolved
candidates before builder plugin/provider opening and generations before persistence and publication, so broader document representations are not an
alternate permission path. Boot and internal kernel maintenance are not administrative requests.

Config, detached credential and root-owned mutation work carries its original authenticated
identity to effect admission. The shared admission gate serializes not-yet-started work with
local configuration-policy publication; queued work authenticates again against the current
chain and must retain the same principal, asserted role set and operation grant. A changed role set
requires a fresh request; old request roles cannot continue feeding credential mint ceilings. The config worker rechecks after
its blocking-work queue and before persistence. Failure before admission returns `forbidden`
without the requested effect. Provider unavailability also fails closed at this boundary.
Once an effect has been admitted, local policy publication waits for its custody section;
revocation cannot undo an already committed Store write. Completion and retained receipt
reconciliation continue to report the actual outcome. HTTP cancellation is not rollback.

This is a **local engine admission** guarantee, not instantaneous fleet or issuer revocation.
An external admin provider is called again, but its own cached JWKS, introspection, role and
revocation data determine what it can observe; operators must qualify the pinned provider's
expiry, refresh, outage and revocation behavior. The shared static operator credential still
identifies all holders as the same full-authority operator. Data-plane virtual-key revocation
is a separate mechanism: it is applied synchronously on the writing node, while peers may serve
the prior set during refresh (five-second staleness windows, approximately two windows with a
healthy Store; freshness can degrade during Store outage). No credential-provider or fleet-wide
instant revocation claim follows from a successful local mutation.

## The error contract

Ordinary `/api/v1/admin` refusals (including 401, unmatched-path 404, and wrong-method 405) use this shape. The explicitly selected durable `/adjust` action profile can instead return its typed outcome body at non-2xx statuses. Branch on known `code` values and preserve unknown strings; never branch on human-facing `message`:

```json
{
  "code": "BUSBAR-NNNN",
  "error": {
    "code": "not_found",
    "reason": "unknown_resource",
    "message": "pool `west` not found",
    "request_id": "r_0123456789abcdef",
    "retryable": false,
    "details": {}
  }
}
```

The top-level `code` is the diagnostic banner for the error (one per `error.code`; see [diagnostics](diagnostics.md)). Inside `error`:

- `code` is the stable string in the table below; `reason` is a finer member of a closed table (it is `null` only for `internal`) and `details` carries that reason's structured fields (an empty object when it has none). Both are additive: branch on `code`, then optionally on `reason`, and preserve values you do not know.
- `request_id` is the same id the response carries in its `X-Request-Id` header, so a refusal can be matched to the server log and audit row.
  The engine always mints it. A client may send its own `X-Request-Id` (1 to 128 of `[A-Za-z0-9._:-]`): it is kept beside the engine's id as `client_request_id` on the request's audit rows and echoed in `X-Client-Request-Id`; an invalid one is dropped without comment. A W3C `traceparent` (and `tracestate`) is accepted: the trace id is kept as `trace_id` on the audit rows, and the answer carries `traceparent` on the same trace, naming the admin span.
- `retryable` is `true` only for `rate_limited`, `unavailable`, and reason `idempotency_in_flight`. It is `false` for everything else, including `version_conflict`: a stale `If-Match` needs a re-read and a fresh decision, not an automatic retry.

| `code` | HTTP | Meaning |
|---|---|---|
| `not_found` | 404 | The named resource (or path) does not exist |
| `unauthorized` | 401 | No or invalid admin credential |
| `method_not_allowed` | 405 | The path exists, but not with this method |
| `forbidden` | 403 | Authenticated but under-scoped: reason `insufficient_scope` (RFC 6750 §3.1), `details.required_scope` (and `details.required_verb`) name what would have sufficed, and the response carries `WWW-Authenticate: Bearer error="insufficient_scope", scope="<required_scope>"`. Reason `foreign_principal`: `GET /operations/{key}` with a `principal` naming another principal, which no scope reads, so no scope is named and no challenge is sent |
| `invalid_request` | 400 | Malformed body, bad parameter, malformed `If-Match`, malformed `Idempotency-Key` (reason `malformed_idempotency_key`), or a malformed pagination cursor |
| `precondition_required` | 428 | The deployment requires a conditional write (`auth.require_if_match: true`) and the request carried no `If-Match` (RFC 6585 §3; reason `if_match_required`). Read the resource for its `ETag` and resend with `If-Match` |
| `version_conflict` | 409 | Your `If-Match` is stale: re-read the resource for a fresh ETag and review it before resubmitting (`retryable` is `false`) |
| `conflict` | 409 | State/precondition refusal. Recovery is operation-specific: base ownership and immutable grants require a changed proposal; an in-flight replay or config race requires reconciliation before retry |
| `unpriced_class` | 409 | **Terminal**: a usage read (`GET /usage`, `/groups/{name}/usage`, `/keys/{id}/usage`) hit a billable class or lane the rate card in force names no price for, so the figure cannot be priced (see [configuration.md](configuration.md#per-plane-rate-cards-toolsrate_card-agentsrate_card-streamsrate_card-decisionsrate_card)) |
| `idempotency_mismatch` | 409 | The caller action is already bound to different exact request bytes; no second effect |
| `mutation_applied` | 409 | The named key mutation committed; subsequent cache/readback reconciliation failed. Read the typed effect/recovery fields |
| `action_in_flight` | 409 | A durable adjustment action was claimed but its receipt binding is not available; reconcile, never start another delta automatically |
| `request_too_large` | 413 | Admin request exceeds the listener body limit |
| `rate_limited` | 429 | The principal's per-minute mutation budget is spent (`Retry-After: 60`) |
| `internal` | 500 | An internal failure (details are logged server-side, never returned) |
| `unavailable` | 503 | The node could not take the request into its administrative loop, or could not record what the operation would do (an administrative write that cannot be journalled is not performed). Retry later |

`version_conflict` names stale revision intent. Reread and review the new proposal before resubmitting; do not automatically rebase an approved mutation. `conflict` recovery depends on the operation, never message parsing.

## Pagination

Every list endpoint speaks one envelope: `{ "items": [...], "next_cursor": "..." }`. `next_cursor` is nullable: a string means more rows, null means the end; round-trip it verbatim into `?cursor=`. It is **opaque** by contract (never parse it or build one).

**Keyset cursors, bound to their query.** A cursor names the last row a page served, and the next page resumes strictly after it in the list's order. A row added or removed between pages therefore never makes a page repeat a row already served or skip a row that was there when the walk began; a row added behind the cursor is seen by the next walk. Each cursor is bound to the operation that issued it and to that read's filters (every query parameter except `limit` and `cursor`; `/audit` filters include `chain=`). Sent to another list, or to the same list with any filter changed, it is `400 invalid_request` with `error.reason: cursor_mismatch` and nothing is read: restart the walk without `cursor`. A cursor that is not one this engine issues is `400 invalid_request`, `malformed_cursor`. A `/audit` ascending feed cursor behind the retained rows is `410 cursor_expired` with `details.oldest_available`.

**One `limit` rule.** `?limit=` bounds the page on every list. Absent, the list's default applies. A decimal integer is clamped to 1..cap (`0` reads one row, `5000` reads the cap). Anything else (`abc`, `-1`, `2.5`, `+5`, an empty value) is `400 invalid_request` with `error.reason: invalid_query_value`, on every list: a malformed limit is never silently replaced by the default.

| List | Default limit | Cap |
|---|---|---|
| `GET /keys` | 200 | 1000 |
| `GET /groups` | 200 | 1000 |
| `GET /audit` | 200 | 1000 |
| `GET /config/versions` | 100 | 1000 |
| `GET /hooks` | 200 | 1000 |
| `GET /plugins?type=` | 200 | 1000 |
| `GET /trust` | 200 | 1000 |
| `GET /kinds`, `/kinds/{kind}/instances`, instance views | 200 | 1000 |
| `GET /usage` (range mode), `/audit/keys`, `/ledger/rate-history`, named-map lists | 200 | 1000 |

`/groups` is paginated because `plan_mint_group` auto-provisions a leaf group per self-service key mint, so the group tree grows at runtime and is not safe to return unbounded. `GET /trust` pages the kernel's trust keys in instance, counterparty and item order, each counterparty directly before its own items.

**Changed in 1.6.0** (nothing is migrated: a client re-reads from the first page). Before it, `/groups`, `/audit`, `/config/versions`, `/hooks` and `/plugins` answered a malformed `limit` with their default page instead of refusing it, only `/keys` refused it; the OpenAPI document described the `/groups` cursor as an unbound live offset; and `GET /trust` returned every key at once as `{keys}`. A cursor issued by an earlier engine for a list whose binding differs is refused with `cursor_mismatch` or `malformed_cursor`; restart that walk.

### Audit coverage and bounded range retrieval

Every admin write an authorized caller sends writes exactly one audit row, whether
its handler applies it (`outcome: "applied"`) or refuses it (`"rejected"`). The
row's `action` is the one the operation states in the served document as
`x-busbar-audit-action` (beside `x-busbar-verb`), and the row carries the request's
`request_id` (its `X-Request-Id` answer header) and its `Idempotency-Key`. An
operation with no `x-busbar-audit-action` (the stateless `POST /config/validate`
dry run) writes no row. A request refused for its scope is not that operation's
row: it records `admin.forbidden`, once per principal per rate window, so a client
that keeps hammering a forbidden write cannot flood the log.

An admitted admin write that waits (queued behind another change, a key revocation included)
is judged again immediately before its effect. If its authority no longer stands, the
caller gets the same 403 and one `admin.forbidden` row is written, outcome `rejected`,
naming the principal it was admitted as and the route without its query; its `data` is
`{"reason": <class>}`, one of `provider_removed` (the verifying position or its
definition is gone), `credential_rotated` (the verifier is configured otherwise),
`key_not_standing` (the admin key is revoked, disabled, expired, rotated, deleted or no
longer carries its admin grant) and `binding_or_ceiling_changed` (the provider's ceiling
changed, or the bindings or ceiling no longer admit the write). The row never carries a
credential, header or token.

A plane's own rejected rows (for example, an A2A browser line that refuses an
unlisted `Origin` or an unparsable body before any credential is judged) are limited
per plane instance by two gates: one for rows with no verified principal (including
a caller an open chain admits as `anonymous`) and one for rows about a verified
principal. Each gate has its own budget of 60 rows a minute and
writes the first row of an identical (action, resource, principal) once per minute,
so anonymous traffic can never use up the budget for rows about verified principals.
Every row a gate holds back is counted. The count is written as one
`plane_audit_suppressed` row: `resource` is the count, `principal` is
`plane-audit-limiter/<instance>/anonymous` or `.../verified`. That row is written at
the gate's next rejected row in a later minute, when a reload retires the instance,
or at a graceful node stop, before the stop's final audit flush. A killed process
(SIGKILL, crash, out of memory) loses the counts it still holds: at most one minute
of held-back repeats per gate. No first row is lost.

A destination the operator has not approved is never dialled: core's Verify step
refuses it (the caller gets 403, not trusted). When the trust book holds the
destination and refuses it, Verify writes a `destination_unverified` row, outcome
`rejected`, principal `kernel`. Its `resource` is
`plane=<instance> destination=<name> why=<word>`, where `<word>` is `unknown`,
`unsighted`, `quarantined`, `not_approved`, `changed` or `unknown_item`. A
destination no record names (`unregistered`: its name is whatever the request
named) is refused and logged (`busbar::audit`) but writes no row. The row never
carries approval material or any byte of the request.

These rows pass one node-wide gate with a budget of 60 rows a minute: the first
refusal of a (plane, destination, why) is written once per minute, and every
refusal the gate holds back is counted. A destination's count is appended to its
next row as `;suppressed=<n>`, or written as its own row (the same `resource` with
`;suppressed=<n>`) once its minute has passed or at a graceful node stop. A
destination the budget holds back is counted under `plane=<instance> why=<word>`
(no `destination`). A killed process loses the counts it still holds: at most one
minute of held-back repeats. No first row within the budget is lost.

`GET /audit` is the newest-first (or, with `order=asc`, oldest-first feed), filtered
keyset list of the admin audit (`semantics: "keyset"`). Its `returned_from` and
`returned_to` identify the actual page bounds; `retained_from`, `retained_to` and
`retention_limit` describe the unfiltered view the page was cut from.
All these exact quantities are decimal strings, with null bounds for empty sets.
`truncated` means matching rows remained in that observation. A page resumes
strictly after the last row's position, so concurrent appends never make a page
repeat or skip a retained row; a null `next_cursor` ends a newest-first list.
The cursor is bound to `/audit` and to the filters it was issued under (see
Pagination above). `complete` is true only on an ascending read that caught up,
and only for one chain.

Every node writes its admin audit to a chain of its own (`chain` on each row: the
node id, or `admin` for the single chain a 1.5.5 store carried); `seq` and
`prev_hash` count within that chain, so verify each chain separately. With a store
attached, `GET /audit` reads the store in both orders. An attached Store that
is unavailable returns `503 unavailable`. A node without an attached audit
Store reads its local ring. Without `chain=` it is the
fleet view: every chain merged by `at_ms` (or `ts`), then chain, then `seq`; an
ascending read of several chains never reports `complete: true`, because a node
can commit a row behind a cursor already past it. With `chain=<id>` it is that
chain in `seq` order, and `complete` keeps its meaning. Each page's `chains` lists
every chain of the unfiltered view with `retained_from`, `retained_to`,
`retained_count` and `head_hash`; a count below `retained_to - retained_from + 1`
means rows are missing inside the range. In the fleet view `returned_*` and
`retained_*` are the `seq` of the first and last row in their own chains. `chain`, `chains` and
`chain=` arrived in 1.6.0.

**Rows that arrive behind a cursor are served, never skipped.** A row can arrive
behind a cursor already handed out: a fork of a `seq` the reader read (evidence of split brain, a
restored node or tampering), a lagging node's row stamped below the cursor, a row its node
committed out of order (filling a gap in what the reader passed, or below it), or a whole chain
whose clock is behind. An ascending cursor therefore carries, for every chain with rows behind it,
the runs of that chain's `prev_hash` line it passed (at most 8 per chain, each its newest row and
the lowest `seq` it reaches) and a fixed-size count and digest of the chain's other rows behind it.
A row arriving later lies off every run (a run never reaches below its lowest `seq`), so it
changes that count and digest. When a read finds them changed, it re-reads that chain: every row
of it behind the cursor off the runs, in `(seq, hash)` order, first on the page, before any row
past the cursor. The page then says `late: true`, and `late_rows` (a decimal string) counts those
first items, which are out of time order. A row that fills a gap is served once. Rows the reader
already holds may repeat, byte-identical (the other forks of a re-read chain, and the rows of a
chain with more than 8 gaps below its eighth run); none is skipped: the fleet view is
at-least-once, the chain view (`chain=`) delivers each `(seq, hash)` once except on such a
re-read. A re-read resumes where its page ended, so a reader always finishes it; a row arriving
during it is served by it or by exactly one more re-read. A chain holding more than 32 such rows is
served complete, its line too, in `(seq, hash)` order, with `overflow: true`, so the reader can
rebuild it whole. No re-read ends in `410 cursor_expired`. Each re-read logs one WARN naming the
chain, and every row served this way counts in `busbar_audit_late_rows_served_total{view}`
(`fleet` or `chain`): alert on any increase.

**The feed cursor.** Every `/audit` `next_cursor` is `k2.audit.<filter-digest>.<base64url>`:
opaque binary, encoded once, tagged (HMAC-SHA256) with a key derived from `auth.signing_key`, for
the read and filters it was issued under. It is signed, not encrypted: a client can read the chain
names, counts and row hashes in it. Every node with the same signing key accepts it; no cursor
state is kept on a server. An edited cursor, or one sent with other filters, is `400
invalid_request` (`malformed_cursor` or `cursor_mismatch`), never interpreted. After a signing-key
rotation the cursors of the last 16 keys stay accepted; removing `auth.signing_key` drops its keys
(their cursors are `400 malformed_cursor`). A node without a signing key tags with one random key
per process: its cursors do not survive a restart (`400 malformed_cursor`: restart the walk), and
no other node can verify them, so where more than one node is `live` (the `core/process` view
`nodes`; a process that crashed stays `live` until its lease lapses, at most 9 s) and no
`auth.signing_key` is configured, every `/audit` read and `/audit/stream` is `409 conflict` with
`error.reason: cursor_key_unshared`: configure the same `auth.signing_key` on every node. That
refusal comes before any other answer that carries a cursor (a `410 cursor_expired` restart
included). An audit read uses the roster as one scan of it saw it, at most 9 s old.

The cursor names the chains that can still produce rows. A chain whose node is retired from the
roster (`stopped` in `nodes`: it released its lease, or its lease was closed) and that the reader has
read to its end (every row of it behind the cursor) leaves the cursor: its rows are folded into one
fixed-size digest, so the cursor grows with the LIVE chains behind it, not with every node a
deployment ever ran. A row that later arrives on such a chain (a fork restored on it), or a whole
ended chain whose rows arrive behind the cursor, still moves that digest: the ended chains are then
re-read once (flagged `late`, rows repeat, none is skipped). When rows of ended chains the reader was
handed are gone instead (removed by retention, or deleted), the page that finds it says `missing:
true` and the node logs one WARN saying rows are missing; the ended chains still held are re-read
the same way. A node that crashed is `lost`, not
`stopped`, and stays in the cursor until its lease row is closed. Each live chain costs about 57
bytes of cursor (more with gaps or forks behind the cursor, up to about 500). `?cursor=` carries
at most 2048 bytes; a longer cursor is sent in the `X-Busbar-Cursor` request header instead (any
cursor may be), never in both (`400 malformed_cursor`); the header carries at most 11.5 KiB and the server never
mints a cursor past 11 KiB, which the admin listener carries with room for the request's other
headers (its HTTP/2 header list is 16 KiB). **The bound**: where the cursor a fleet page would
carry does not fit (about 190 live chains behind it with no gaps or forks, fewer with them), no
cursor is minted and nothing is served: the read is `409 conflict` with `error.reason:
cursor_capacity`. That is the bound on LIVE chains in one fleet read, never reached by ended chains;
read each chain with `chain=` (one chain's cursor always fits), as `/audit/stream` does.

There is one cursor format: `/audit` mints only `k2` cursors and never reads a `k1` cursor bound to it:
ascending, it is `410 cursor_expired` with
`details.oldest_available`, a `k2` cursor that restarts the walk from the oldest retained row;
descending, it is `400 malformed_cursor` (restart the walk without `cursor`). The
`oldest_available` of every `410` is a `k2` cursor too. On the `/audit/stream` event stream every
event id is such a full cursor after its event (tagged for that chain's stream), so a reconnect
after any event resumes exactly after it; an id that is an audit position in a form older than
`v4:` is answered `410 cursor_expired` with an `oldest_available` that restarts the stream, and any
other id that is not an audit position is `400 malformed_cursor`.


`GET /audit/range?from=F&to=T` reads the **separate sealed unit audit chain**, in
ascending audit position. Keep the original inclusive `from` and `to` unchanged
and round-trip each `next_cursor` as `cursor` until it is null, even if `records`
is empty. The first page pins `snapshot_to` to the lesser of `to` and the newest sealed position in a fully indexed, Store-confirmed
journal group. This is `semantics: "bounded_live_range"`: later appends do not extend
the range, but retained storage can change between requests. No snapshot is held.
The cursor is scoped to the node, incarnation and requested bounds; malformed,
mismatched or expired-incarnation cursors receive `400 invalid_request`.

Legacy `from`/`to` continue to echo the request. New `returned_from`/`returned_to`
are actual returned bounds (null on an empty page). `truncated` means further
bounded scanning is required, and is equivalent to non-null `next_cursor`.
`complete` is true only on a terminal page after this traversal observed every
requested audit position; it does not certify signatures or guarantee retention
for later reads. `incomplete` carries forward a detected gap or missing/oversized
journal record. `gaps` lists newly detected missing inclusive audit intervals,
including an unsealed requested tail. Do not infer completeness from HTTP 200,
requested bounds, an anchor, a full page or an empty page. Deduplicate by chain
identity and position, verify hashes/signatures, and preserve coverage metadata.
Audit positions are 1-based; `from=0` includes the first position without inventing
an audit record at zero.

Each stored page examines at most 64 original journal positions and decodes frames
of up to 128 KiB each. The page keeps its pinned end across concurrent appends.
The native Store returns each requested frame in one value. Store calls run
outside the durability lock. The ring fast path returns up to 1024 retained unit
records, along with applicable certificate lines.
`scanned_positions` and `scan_limit` expose the Store position work bound. This
bounds the number of original frames requested and the encoded bytes accepted for
decoding. The Store plugin controls response latency.
Missing or oversized records mark `incomplete`; malformed, unreadable or corrupt
records refuse the read rather than silently skipping them. Each record's journal
digest is checked; this paged read is not a whole-journal verification operation.

`retention.ring_from`/`ring_to` identify the ring at page capture. After an Ephemeral retention cut, `durable_from` names the
first audit position above the verified base, `durable_from_known` is true, and
`truncated_below_base.base_seq` identifies the cut. Without a cut the floor
is unknown. A requested older range reports missing coverage explicitly. All new sequence/scan values and gap endpoints
are exact decimal strings; existing numeric envelope fields retain their wire
format. The published anchor is at or before the pinned upper bound; its history
may itself be pruned, in which case it is null. This sealed unit chain does not
replace the separate admin mutation ring.

### Live streams: `GET /audit/stream` and `GET /records/stream`

The admin audit log and the per-unit records are also served live, as `text/event-stream`
answers (server-sent events, as browsers' `EventSource` reads them). A stream holds its
connection open and sends each row or record as its chain grows, so a reader such as Console's
relay never polls.

| Stream | Serves | Each event | Admitted by |
|---|---|---|---|
| `GET /audit/stream` | The rows `GET /audit` serves, of ONE chain (this node's own unless `?chain=` names another), in `seq` order | `event: audit`, `data` an `AuditEntry`, `id` the row's position | the grant of `GET /audit` (`get_audit`) |
| `GET /records/stream` | The records `GET /records` serves, in chain order, priced at read as `GET /records` prices them | `event: record`, `data` a `UnitRecord`, `id` the cursor that resumes after the record | the grant of `GET /records` (`get_records`) |

Each stream is authorized as its read, by name: a role with `verbs: [get_records]` may open
`GET /records/stream` and is refused `403 forbidden` on `GET /audit/stream`; no credential is
`401 unauthorized`. No grant reaches a stream that does not reach its read.

**Resume.** Every event carries an `id`. Reconnect with `Last-Event-ID: <id>` (an `EventSource`
does it by itself) and the stream continues with the event after it: nothing sealed while the
reader was away is missed and nothing is repeated. Without `Last-Event-ID` a stream starts at the
oldest row or record its chain retains, as the reads do; `GET /records/stream` also takes
`?cursor=` (a `GET /records` `next_cursor` or an event id) and `?from_ms=` (a seek) for its start.
An id of another chain or node is `400 cursor_mismatch`, a malformed one `400 invalid_request`,
and a position no longer retained `410 cursor_expired` (`details.oldest_available` resumes from
the oldest retained). The audit stream reads one chain so that its position is exact: the merged
fleet view of `GET /audit` can gain a row behind a cursor already past it, one chain cannot.

**Filters.** `GET /audit/stream` takes `GET /audit`'s `action`, `resource`, `severity`, `kind`,
`instance` and `limit`; `GET /records/stream` takes `GET /records`' filters, `limit` and `to_ms`.
An unknown or repeated parameter is `400 invalid_request` (a mistyped filter must not widen a
stream). `wait` is not a stream parameter: a stream waits for each event itself.

**Bounded per connection.** At most one page (`limit` events, default 200) is queued ahead of a
reader. A reader that takes no event for 30 seconds (the feeds' longest `wait`) while that page is
full is slow: the stream sends a closing event and ends, and the reader reconnects with the last
id it read. With nothing to send for 30 seconds a stream writes a `: keepalive` comment line.
Nothing about a stream is kept once it ends.

**How a stream ends.** The last event of every stream that the node ends is `event: close` with
`data: {"reason", "message"}`:

| `reason` | Why |
|---|---|
| `slow_reader` | the reader took no event for 30 seconds while a whole page waited for it |
| `draining` | the node is shutting down; reconnect to it, or to another node |
| `unavailable` | the chain did not answer; reconnect to read on |
| `cursor_expired` | the stream's position is no longer retained |

A connection the listener closes (its `limits.request_timeout`, a proxy) ends without a closing
event; the reader reconnects with `Last-Event-ID` the same way. A node that binds no audit chain
answers both streams `404 not_found`.

```sh
# Follow this node's admin audit log, starting after the row the relay last stored
curl -N -H "Authorization: Bearer $TOKEN" -H "Last-Event-ID: $LAST" \
  "https://admin.example:9090/api/v1/admin/audit/stream?action=key"
```

## Exact-number client profile

`x-busbar-exact-numbers.profile: lossless-number-token-v1` describes the legacy numeric wire. Parse raw JSON integer/decimal tokens losslessly before binary64 conversion. Existing Count values are signed i128 mantissas at scale 6 (range -170141183460469231731687303715884.105728 through 170141183460469231731687303715884.105727). Existing u64 counters range from 0 through 18446744073709551615. For example, `9007199254740993` and `9007199254.740993` must survive parsing unchanged. An already rounded JavaScript Number cannot be repaired later.

Count units follow the field's billable class; `spend_cents`, `spend_micros` and ledger nano-units are distinct. The schema marks exact fields with `x-busbar-exact-number`; a double format is not promised for Count. New exact quantities use decimal strings. Existing numeric fields retain their numeric wire types; a browser adapter delivers exact strings after raw-token parsing.

## Concurrency: ETag + If-Match

Optimistic concurrency is **one mechanism across the whole surface**: the RFC-7232 `If-Match` header; there is no body-level `expected_version` twin:

- **Config plane** (hooks, groups, config, admin-auth): the ETag is the durable config generation, quoted and scoped to the deployment: `ETag: "<deployment_id>.<config_generation>"` (for example `"dep_0123456789abcdef0123456789abcdef.42"`). It is a strong tag, shared by every config resource, and it is built from the `config_generation` that `GET /info` reports, not from the `config_version` counter. Treat it as opaque and send it back verbatim. It rides on `GET /hooks`, `GET /hooks/{name}`, `GET /groups`, `GET /groups/{name}`, `GET /config`, `GET /admin-auth`, and on **every successful config-plane mutation response** (including the `204` from a hook or group DELETE), so a scripted mutation chain never needs a re-read.
- **Every other `GET`** carries a weak digest `ETag` and answers `If-None-Match` with `304 Not Modified`; config reads answer it against the generation tag above. Hook status and group usage reads use the weak digest, including `GET /hooks?include=status` and `GET /groups?include=usage`. Read the hook or group definition for the strong tag to send in `If-Match`.
- **Keys**: each record's ETag is a 16-hex-char digest of its mutable metadata, returned in the `ETag` header of `GET /keys/{id}`. `PATCH` and `DELETE /keys/{id}` accept it.
- `If-Match: *` matches unconditionally (no guard). An absent header is also unguarded, unless `auth.require_if_match: true` is configured: then a guarded config mutation without `If-Match` is refused `428 precondition_required` (`if_match_required`, RFC 6585); `GET /whoami` reports the setting as `require_if_match`.
- A stale tag is `409 version_conflict` and nothing changes. A **malformed** `If-Match` is `400 invalid_request`. A broken guard never silently passes as "no guard".

Guarded mutations: `POST /hooks`, `PUT|DELETE /hooks/{name}`, `PATCH /hooks/{name}/settings`, `POST /groups`, `PUT|PATCH|DELETE /groups/{name}`, `PUT /admin-auth`, `POST /config/apply`, `POST /config/rollback`, `PUT /config/settings`, `PATCH|DELETE /keys/{id}`. Deliberately unguarded: `validate` (stateless), `reload` (returns to disk truth unconditionally), `cache/flush`, key create/rotate (no versioned resource).

Plugin artifact preconditions are independent of the config generation: an install may replace an archive without incrementing `config_version`. A disk-backed `PluginView.archive_sha256` is the SHA-256 of the complete `.tar.gz` bytes read for that catalog response, not the digest of its library or the loaded generation. Rows without a readable archive omit it. Send `expected_archive_sha256` in the rollback JSON body, or as the query parameter on `DELETE /plugins/{file}`. It must be exactly 64 lowercase hexadecimal characters. Omission preserves unconditional behavior; explicit null in the rollback body is invalid. A changed or missing guarded archive returns `409 conflict` before deletion, pin persistence, rebuild, or publication. Install, inventory read, comparison, and mutation share the engine's config transaction; external filesystem writers are outside that process-local serialization.

`POST /restart` accepts the same optional `If-Match` config ETag as every config write (`"<deployment_id>.<config_generation>"`, from any config read or write). It also still accepts the bare quoted `config_version` (`"7"`) it took first, so an existing client keeps working; new clients send the ETag. The comparison and drain admission happen under the config mutation lock. A stale tag or version returns `409 version_conflict` without requesting a drain; a malformed header returns `400 invalid_request` (`malformed_if_match`), and its message names the ETag form. Omission or `*` remains unconditional. The existing `confirm` and supervisor checks still apply. This fences the generation at admission, rather than promising that no later configuration request can arrive during draining.

### The two config counters: `config_generation` and `config_version`

Two different numbers ride on config responses. They are not the same number and not interchangeable.

- **`config_generation`** is the durable config generation. It is a row in the Store (`busbar.config.generation.v1`), advanced by compare-and-set to `max(stored, this process's last value) + 1` before every publication, so it never repeats across restarts and is one sequence for every engine on the same Store. (An engine with no Store has nowhere to keep it: it starts at `0` and counts up per process.) Reported by `GET /info`, `GET /config`, `GET /config/tree`, the `configuration` object of config responses and operation records; it is the number inside every config-plane ETag.
- **`config_version`** is a per-process counter held in memory. It is `0` for the first configuration a process builds and is raised by one for each configuration this process publishes. It is lost on restart, it is not shared between engines, and it is not in `GET /info`. It is the number in mutation responses (`{applied, config_version}`, `{reloaded, config_version}`, `{restored_version, config_version}`, `PUT /admin-auth`, `PUT /config/settings`, `DELETE /overlay/{section}`, plugin rollback), in `GET /config/settings`, `GET /config/tree` and the `configuration` object (which also carries `config_generation`), and it is the number `GET /config/versions`, `GET /config/versions/{v}`, `GET /config/diff` and `POST /config/rollback {"version": N}` index (the retained history is in memory, at most 100 entries, and starts empty on each process).

`GET /config` reports both: `version` is `config_version`, and `config_generation` is the durable generation.

| Event | `config_generation` | `config_version` |
|---|---|---|
| Process boot | with a Store, advances by one (a restart never repeats a value); without a Store, starts at `0` | starts at `0` |
| Config apply, reload from the base file, rollback, hook, group, named-map, settings and admin-auth change, plugin reload, plugin rollback | advances (by one for a successful publication; a refused or failed publication can leave a gap) | advances by one |
| An apply that changes nothing | advances: it is still a publication | advances by one |
| `DELETE /overlay/{section}` on a section with no overlay state, a plugin install (which replaces an archive and publishes nothing) | unchanged | unchanged |
| Process restart | continues from the Store (per process, so back to `0`, without one) | resets to `0` |
| Another engine on the same Store publishes | this engine's reported value stays at its own last publication until it publishes or restarts; the Store row moves | unchanged |

To answer "has the configuration changed since I last looked", compare `config_generation` (from `GET /info`, or the config-plane ETag, which is built from it), never `config_version`: the generation survives restarts and a changed value always means a new publication, while `config_version` goes back to `0` after a restart and can then match an old reading by chance. The `config_generation` of an applied admin audit row is this durable generation: the value `GET /info` reported once the change was published, so it compares directly with `GET /info` and the config ETag. The ETag is the value to send in `If-Match` on the config plane, `POST /restart` included; `/restart` alone also still accepts a bare quoted `config_version`.

## Discovery

```
GET /api/v1/admin/openapi.json
```

The OpenAPI 3.1 schema of the whole surface: generate a client, or point tooling at it. Every path it lists resolves (a node serves it unfiltered — see below); its known error codes cover the envelope above (clients tolerate future strings); every operation is annotated with `x-busbar-required-scope` from the same matrix the middleware enforces (all three are test-locked). Browse it rendered, endpoint by endpoint, in the [API reference](https://getbusbar.com/docs/api/).

The document states the wire exactly, so a client generated from it reads every answer:

- **Open enums.** A response value that can grow (an error `code`, a state, a reason, a category) is an open string: `type: string` and `x-busbar-extensible-enum: true`, its values today listed in `x-busbar-known-values`. A client keeps a value it does not know instead of refusing the body. A value that can never grow stays a closed `enum` (`x-busbar-closed-enum` says why).
- **Time units.** Every time member states its unit as `x-busbar-unit`: `s` (Unix seconds, or a duration in seconds), `ms` or `us`. A name ending in `_ms`, `_us`, `_s` or `_secs` says it too; an unsuffixed instant (`created_at`, `ts`, `as_of`) is seconds unless its `x-busbar-unit` says `ms` (`ViewPage.as_of`, the rate-card history instants `effective_from`, `effective_until`, `amended_at`). New time members are always `_ms`.
- **Plane grants.** A key carries one grant per plane, `allowed_<root term>`: declared on `POST /keys` and on every key view as `patternProperties` `^allowed_[a-z][a-z0-9_]*$` (a list of names, `["*"]` every item). Each plane row of `GET /kinds` names its `root_term` and its `grant_field`.
- **Every served member is declared.** A test holds each answer of a served node to the served document: its status, media type and schema, and no member of a declared shape served undeclared.

A loaded plane's own admin routes (for example the llm plane's pools and models reads) are in the served document too: each plane's declared OpenAPI fragment is added to the core document, its paths under `/api/v1/admin`, every one of its operations marked `x-busbar-plane` with the plane instance that answers it, and its schemas under `components.schemas`. A path or schema the core document names stays the core one. With no plane admin routes loaded the served document is the core document exactly. The same routes are listed in the plane's `/kinds` row, `runtime.plane.routes` (`route`, `path`, `methods`).

### The API revision: `GET /info` `api_revision`

`version` names the release. `api_revision` (an integer, `1` or more) names the admin API document a release serves: one number per release, the last release's plus one when the document changes shape (an operation, parameter, header, response member, schema member, type or enum value is added; from 1.6.0 on the API is frozen against removing or renaming anything, so a change is always an addition). It never moves between builds of one release, and description-only changes do not raise it. 1.5.5 states no `api_revision` (revision 0); 1.6.0 serves revision **1**. A test holds the unreleased revision's row to a digest of the committed document's structure, so the document cannot change shape without that row being edited in the same change, and released rows are frozen.

What a client does with it:

- Read `GET /info` once per connection (every admin credential may read it) and keep `api_revision`.
- Gate each feature on the revision that added it: use a member or operation added at revision N only when `api_revision >= N`. An engine with a higher revision still serves everything a lower one did.
- An engine whose `/info` has no `api_revision` member predates revision 1: treat it as revision 0 and use only what that older document declared.
- When the revision is higher than the one the client was built against, the client keeps working (everything it knows is still there) and may fetch `GET /openapi.json` to discover the additions.

Revision 1 (1.6.0) adds, against 1.5.5:

- `GET /info` `api_revision` and `build` (`{auth_modules, hook_plugins, weighted_floor}`); the `Idempotency-Key` header declared on `POST /trust/approve` and `POST /trust/revoke`; `provider` on each row of the `core/routing` view `pools`
- `delivery` on each `GET /records` unit record
- `issue` on `POST /keys` and `issued` on its answer (replacing the 1.5.5 `issue_aws_credential`); the `egress.*` audit actions
- `by_member` on `GET /usage` (replacing the 1.5.5 per-model rows and `tokens_*` fields)
- `POST /{term}/{name}/approve`; the trust view `rulings`
- `plane` on the `amend-rate-history` body; `rate_card` and `per_request_fee` left the `PUT /config/settings` root body (they are the models plane's `pools.rate_card` and `pools.fees`)
- `provider_protocols` on the describe of a plane instance (`GET /kinds/{kind}/instances/{id}`): the words a provider entry's `protocol` names that plane by
- `engine_identity` on `GET /info` (`{identity, public_key, observed_at_ms, signature}`): proof of the identity the engine holds across restarts, under a key derived from `auth.signing_key`; see `GET /info` below
- The reason `config_candidate_refused` (400 `invalid_request`, `details: {cause, detail}`): a hook write (`POST /hooks`, `PUT` and `DELETE /hooks/{name}`, `PATCH /hooks/{name}/settings`) whose configuration candidate was refused other than by the edited hook's own open; `hook_no_ack` is declared on `POST /hooks` and `PUT /hooks/{name}`
- `GET /records` items name no `model` or `pool` member (RULES D.6: the core admin wire names no plane fact): a record's plane facts are its `attributes`, as its kind's `/kinds` `record_attributes` declare them (the llm plane: `model`, `pool`), and `attr.<name>=<value>` replaces the `model` filter
- Every list is a keyset list bound to its query: `cursor_mismatch` (400) is declared on every paged list, `limit` is an integer parameter refused when malformed on every list, and `GET /trust` takes `cursor` and `limit` and answers `{items, next_cursor}` (replacing `{keys}`). See Pagination
- `GET /audit/stream` and `GET /records/stream`: the admin audit log and the per-unit records as live `text/event-stream` answers, resumed with `Last-Event-ID` (see [Live streams](#live-streams-get-auditstream-and-get-recordsstream))
- The document states the wire it serves (CONSOLE-API-GAPS #2, #3, #16): every extensible enum is an open string, `type` plus `x-busbar-known-values` in place of a closed `enum` (the values and the wire are unchanged; a client keeps a value it does not know); `x-busbar-unit` (`s`, `ms` or `us`) on every time member; `root_term`, `grant_field` and `served` on each plane row of `GET /kinds`, declared; `runtime.plane` of a plane describe is `{facts, routes, last_refresh}`, declared (the always-empty `collisions`, `claims` and `egress` are no longer served); the plane grants `allowed_<root term>` declared on `POST /keys` and on every key view; `GET /healthz`, `GET /livez`, `GET /readyz`, `GET /metrics` and `GET /metrics/hooks` are operations of the document
- Usage views count by the plane's own units (1.6.0 is a breaking release; nothing is aliased): `GET /keys/{id}/usage` and each `GET /groups/{name}/usage` bucket serve `units[]` (`UnitCountView`, `{unit, count}`, one row per unit the plane ledgered) in place of `tokens`, and a bucket serves `unit_caps[]` (`UnitCapView`, `{unit, cap}`, one row per unit a limit caps) in place of `tokens_cap` (a cap row's `unit` is the name the limit's `of` gives). The describe of a plane instance (`GET /kinds/{kind}/instances/{id}`) gains `runtime.plane.facts.unit_sums` (`[{name, classes}]`, the sums the plane declared) and `runtime.plane.facts.units` (every name its rate card, a limit and a budget accept: its classes that are not fee units, then its sum names). The Limit and Group runtime-validation texts say "member set references"

### Configuration form schemas

The same document publishes `x-busbar-config-schemas` with `version: 1` and
`context: "user_configuration"`. Its `schema` is a standalone JSON Schema 2020-12 document:
extract that object before resolving its local `#/$defs/...` references. The document declares
`x-busbar-settings-profile: "integer-token-v1"`; numeric fields marked
`x-busbar-integer-token` require the original signed or unsigned integer token, not a decimal or
exponent spelling of the same number. Preserve exact integer values when parsing and editing.

| Configuration path | Definition under `schema.$defs` | Owning grammar |
|---|---|---|
| `auth` | `Auth`, `AuthPolicy`, `MintCeiling`, `RoleBinding` | Host auth input parser and policy prepass; role bindings are nested by provider, then role |
| `identity-providers.<name>` | `IdentityProvider`, `BrowserLogin` | Host wrapper; the named module owns `settings` |
| `export.<name>` | `Export` | Host wrapper and actual export projection resolver; the module owns `settings` |
| `providers.<name>` | `ProviderDeployment` | Deployment override parser; `api_key` is a required SecretRef |
| Separate provider catalog entry | `ProviderCatalogEntry` | Catalog parser; `protocol` and `base_url` are required |
| `models.<name>` | `Model` | The models plane's typed model input parser (a plane section: the root `properties` and `ownership` do not list it; `ownership.other_plane_sections` covers it) |
| `pools` / `pools.<name>` | `Pools` / `PoolDocument` | The models plane's section/pool grammar (likewise a plane section), including reserved section keys, member shorthand and the document parser’s null-to-empty collection behavior; `Pool` describes direct JSON input |
| Host secret-reference fields | `SecretRef` | Actual core SecretRef grammar; never an inline credential |

The export schema derives its producer capabilities from the resolver: supported streams are
`metrics`, `logs`, `traces`, and `events`. `durable: true` is rejected because durable spooling is
unimplemented. Explicit `fields` is an exhaustive replacement; currently only `events` supports
it, and `seq`, `ts`, and `prev_hash` must remain. Module-specific carried streams and omitted-stream
defaults are checked when the normal configuration resolver knows the selected module.

This is a partial user-input document, explicitly marked `x-busbar-partial: true`, rather than a
complete boot certificate. The extension's `ownership` map and each schema's
`x-busbar-runtime-validation` identify checks that require installed modules, plane declarations,
references, resolved secrets or cross-field policy. Other plane sections and protocol-specific
provider options retain their declaring parser's ownership. An installed module's lifecycle
`settings_schema` describes the settings after host secret resolution; it does not replace the
user-input wrapper or authorize copying secret material into a form. Opaque options remain opaque.

### Pinning a released schema

Core authoring definitions now include `Group`, compact `Limit`, `ChildDefault`, admin/overlay `Hook`, and deploy `HookDefinition`. Admin group/hook bodies reference ordinary `ConfigInput*` OpenAPI components for generated clients. The deploy named hook wrapper differs from admin `HookCfg`: `default`, `signals`, `global` and legacy `at` belong to runtime/admin Hook, not deploy HookDefinition. Runtime module selection, fallback/tree references and current policy remain canonical validation requirements. Dynamic settings remain module-owned and are validated after SecretRef resolution.

Read views remain projections, not full writable definitions. Group limits are whole-list replacements, so preserve every unchanged policy from readback deliberately.

The live endpoint requires a booted, authenticated instance. So that tooling can consume the contract without one, every tagged release **attaches the schema as a release asset**: `busbar-openapi-<tag>.json` at `https://getbusbar.com/download/busbar/<tag>/busbar-openapi-<tag>.json`. CI emits it in-repo from the same `openapi_doc()` the gateway serves (test-locked against drift), and its `info.version` is stamped from the binary's version, so each release's artifact is self-identifying. Downstream tooling can pin a client to an exact version and diff the API surface release-over-release without decompiling or running the gateway.

### One document, and how to read its marks

There is one administrative OpenAPI document. It is generated from the code and describes every
operation the build can serve — the 1.6.0 additions included. A node serves it at
`GET /api/v1/admin/openapi.json`, unfiltered; the release asset is the same document. The
shipped document lists 87 operations: 46 `read-only`, 38 `full`, and the admin listener's three
probes (`GET /healthz`, `GET /livez`, `GET /readyz`: no credential, a `text/plain` body, `ok` or
why not), beside `GET /metrics` and `GET /metrics/hooks` (`read-only`; Prometheus text,
OpenMetrics text or the JSON `MetricsDocument`, as `Accept` selects). Each plane that declares admin
operations adds its own at runtime on top of that, so the total a given build serves depends on the
planes it carries. One mark says what a reader cannot tell from the path alone (the document
explains it itself, under `info.x-busbar-marks`):

- **`x-busbar-since: 1.6.0`** — one of the 31 operations in the shipped document that 1.6.0 adds. They
  are answered by the node's administrative loop or by the reads added alongside it: the kernel
  verbs and trust verbs below, `POST /{term}/{name}/approve`, the ledger views, the audit-chain reads,
  the `kinds` reads, `GET /whoami`, `GET /records`, `GET /config/tree`, `GET /operations/{key}` and
  `PUT|DELETE /hooks/{name}/attachments/{target}`.

The 1.6.0 kernel verbs (each is served; every mutation, applied or refused, is audited and spends the CRUD rate budget):

| Operation | Path | Scope | Does |
| --- | --- | --- | --- |
| `verify` | `GET /api/v1/admin/verify` | `read-only` | Verify this node's ledger: every sealed checkpoint re-hashes to its body, no node sequence goes backwards, the book is measured against the last checkpoint, and postings reconcile with the previous release's rows. A failed verification is still `200`: `ok` is the answer and `findings` says why |
| `get_kinds` | `GET /api/v1/admin/kinds[?category=]` | `read-only` | What exists: every kind (the seven engine kinds, one per registered plane, and `core`), with its instance count. A plane row also names its `root_term` (the one root config term its image declared) and its `grant_field` (`allowed_<root term>`, the key member that grants it; null when the plane declares no kind a grant can name). The ETag is `/info.kinds_revision` |
| `get_kind_instances` | `GET /api/v1/admin/kinds/{kind}/instances` | `read-only` | What is running: a kind's instances, each with `plugin`, `state` and `etag` |
| `get_kind_instance` | `GET /api/v1/admin/kinds/{kind}/instances/{id}` | `read-only` | Describe one instance: `config` (under the secret rule), `config_schema`, `state`, `state_schema`, `runtime` (for a plane, `runtime.plane` is `{facts, last_refresh}`: `facts` is what the plane declares about itself, `config_section` and `root_term` among them, and `last_refresh` its last provider-catalog refresh), `health`, `links`, `views`, `actions`. A plane instance also carries `provider_protocols`: the words a provider entry's `protocol` names that plane by, exactly as the plane's image states them (its dialects, in describe order), `[]` when it states none. Core keeps no word list of its own; a word two planes state is listed on both. Group the provider library by plane with it: an entry belongs under every plane whose list holds its `protocol`, and under no plane when none does |
| `get_kind_instance_view` | `GET /api/v1/admin/kinds/{kind}/instances/{id}/views/{view}` | `read-only` | One view's rows, positional in `fields` order (for example `core/routing` view `pools`: live per-member pool status) |
| `plane_record_write` | `POST /api/v1/admin/plane-record-write` | `full` | Upsert one record, by `(kind, id)`, of a kind the named plane declares. `body` must be present and must not be JSON null; omission or null returns `400 invalid_request` (`body is required`). Honors `Idempotency-Key` |
| `adjust` | `POST /api/v1/admin/adjust` | `full` | Correct a recorded unit's counts (below) |
| `recovery_list` | `POST /api/v1/admin/ledger/recovery/list` | `full` | Inspect retained ledger operations whose landing outcome needs an operator verdict (below); observation only, spends the ordinary CRUD rate budget |
| `recovery_resolve` | `POST /api/v1/admin/ledger/recovery/resolve` | `full` | Record an explicit landed or not-landed verdict for the exact retained operation and recovery version (below) |
| `amend_rate_history` | `POST /api/v1/admin/ledger/amend-rate-history` | `full` | Append an attributed, back-dated correction to the dated rate-card history (below) |
| `commit_upgrade` | `POST /api/v1/admin/commit-upgrade` | `full` | Commit the fleet to the release this node runs; a release this node does not run is refused. Honors `Idempotency-Key` |
| `chain_break` | `POST /api/v1/admin/chain-break` | `full` | Deliberately break the journal chain (disaster recovery). `204` |
| `post_plugins_kind_name_reopen` | `POST /api/v1/admin/plugins/{kind}/{name}/reopen` | `full` | Reopen an OPEN plugin instance now, by the kind's manifest word and the configured instance name: its breaker closes with its counts kept and the rest of the cooldown is skipped. `204`; `404` no such kind or instance; `409 state_conflict` when the instance is not open, or is stopped on integrity evidence (a stop is never cleared in place: only a restart, or a reload that opens it again from a verified image). Audited as `plugin.reopen` with the principal, beside one `plugin.health` row (`reopened`). Needs a working admin chain |
| `get_trust` | `GET /api/v1/admin/trust` | `read-only` | Every trust key in the kernel's trust book and its state: what it is approved at and what it was last sighted at. Paged like every list (`{items, next_cursor}`, `cursor`, `limit`; see Pagination) |
| `trust_approve` | `POST /api/v1/admin/trust/approve` | `full` | Approve one trust key at what it was last sighted at. Durable across restart; idempotent with the optional `Idempotency-Key` header (1..128 of `A-Z a-z 0-9 . _ : -`, declared on the operation in the OpenAPI document) |
| `trust_revoke` | `POST /api/v1/admin/trust/revoke` | `full` | Revoke one trust key: refused until approved again. Durable across restart; idempotent with the optional `Idempotency-Key` header (as approve) |

### Retained ledger operation recovery

`POST /api/v1/admin/ledger/recovery/list` observes operations retained by the configured Store when
an operation was sent but its landing outcome could not be established within the Store's receipt
retention window. The list contains identifiers, immutable body fingerprints and recovery versions;
it does not expose the retained bodies or a mutable dollar balance. Listing an operation grants no
resolution authority. Both recovery endpoints require `full` scope and spend the ordinary CRUD
request budget, including the observation-only list.

`POST /api/v1/admin/ledger/recovery/resolve` requires the exact `operation_id`, `body_fingerprint`
and `recovery_version` inspected by the operator, an explicit `verdict` (`landed` or `not_landed`),
and a nonempty `reason` (at most 1024 bytes). Unknown fields are rejected. A verdict must follow an
independent check of the Store's authoritative records. An expired receipt is never evidence that
an operation did not land. The node refuses a stale version, a different immutable body, conflicting
verdicts and an operation it has no current authority to resolve. Cross-node or old-owner operations
require explicit fencing; observing them in a list cannot bypass it.

**After a removal the ledger cells are the evidence, never the receipt.** When a settled unit is
removed, its operations' ledger receipts and recovery heads are deleted together and no tombstone
is kept. If one of those operations is later selected again, it is listed as `landed_unknown` with
no receipt, although its usage and metering are already in the ledger. A missing receipt does not
mean the operation did not land, and `not_landed` would charge it a second time under a new
operation id. So the node checks the ledger itself before it accepts `not_landed` for a usage or
metering operation:

- the operation's receipt is present: it applied, and `not_landed` is refused;
- otherwise `not_landed` is accepted only when one of the ledger cells the operation writes (its
  usage cell for the bucket and window, or its metering row) holds no row at all. The operation
  writes all its cells in one step, so an empty cell proves it never applied. Usage rows older
  than the 31-day horizon are pruned, so an empty cell in such a window is not taken as proof;
- in every other case `not_landed` is refused with `409 recovery_conflict`. The message says the
  ledger cells, not the receipt, are the evidence. The attempt is audited as rejected and nothing
  is posted.

A refused operation stays `landed_unknown`. Read the ledger cells it writes (the key's or group's
usage for that bucket and window, and the key's metering rows for that day) and compare them with
the usage every other writer recorded there. If the cells hold its effect, resolve `landed`: that
settles it and charges nothing more. Cells are totals with no per-operation mark, so this is the
only way to tell. An operation that really did not land, in a bucket that other usage has already
filled, can no longer be resolved `not_landed`. Resolving it `landed` leaves that chunk unbilled; it
never bills it twice. Corrections keep their receipts and are not judged this way.

**Boot adoption applies the same rule, and holds what it cannot decide.** When a node boots and
finds operations owned by a node whose writer has stopped, it retires that writer permanently and
takes over its operations. For a usage or metering operation with no recorded verdict, it decides
exactly as the resolve verb would. If the receipt is present, the operation is settled as landed.
If the receipt is absent and a ledger cell it writes holds no row, the operation never applied, so
it is posted once. In every other case, the operation was usually removed with its unit and then
selected again, and its receipt is gone while its cells already hold its effect. The node does not
decide and does not post it. The operation stays with its old owner, unresolved, and appears in
`list` with that `owner_node` and state `intent` or `landed_unknown`. The node also logs one
error line (`recovery adoption held an operation of a permanently retired writer and did not
post it`, with the operation id, origin node and origin writer) and increments the counter
`busbar_recovery_adoption_held_total`. The gauge `busbar_recovery_adoption_held_operations` reads
how many operations the node holds now. It is set at each boot or recovery replay and goes down as
soon as an operator resolves one. Alert on the gauge: it stays above zero until the work is done.
A held operation does not slow boot, block new traffic or hold back this node's journal trimming.

When a not_landed decision posts an operation again, the post commits only if the receipt and
the empty cell it relied on are still absent at that moment. This holds both for boot adoption and
for an operator's verdict on an operation another node owns. If a write lands in between (a late
apply by the old owner, or another node's post), nothing is posted. The operator's verdict fails
with `409 recovery_conflict`, and boot adoption logs a warning and judges the operation again at
the next replay.

The alarm means a charge is waiting for an operator. Nothing has been billed twice, and nothing
more is billed until someone resolves it. The node logs the hold and counts it again at each boot
or recovery replay until the operation is resolved. Treat any increase as work to do:

1. Find the held operation in `list` by the logged operation id; its `owner_node` is the retired
   node's.
2. Confirm that nothing the retired node sent for this operation is still running. Retiring its
   writer stops its new writes, but not a backend call it had already started. Only then are both
   quiescence attestations true.
3. Read the ledger cells the operation writes, as described above. If they hold its effect,
   resolve `landed`. That adopts the operation under this node, settles it and charges nothing
   more. `not_landed` is refused with `409 recovery_conflict` for the same reason the node held it.

**The audit row records what may be unbilled.** A `landed` verdict on an operation whose receipt
is absent and whose cells all hold rows may leave its usage unbilled, because the cells cannot
show it was ever charged. For that verdict, the `recovery_resolve` audit row carries
`data.possibly_unbilled`: the `operation_id`, its `kind` (`usage` or `metering`), and its counts
exactly as the operation states them. For usage that is one entry per cell, with the `bucket`,
the `window` and the `delta` (requests, billable requests, and units by class per lane). For
metering it is each metering delta. Busbar records the counts and prices nothing. Finance can
price them against the rate card that applied at the time and decide whether to bill them by
hand. Other verdicts leave `data` empty.

The listing shows `can_resolve: false` for every operation another node owns, including held ones.
Resolving still works: resolving an operation another node owns adopts it, after the two
quiescence attestations.

Both `sender_quiesced: true` and `backend_quiesced: true` are required explicit operator attestations: all senders for this operation have been retired or disarmed, and all outstanding backend mutations for it have settled. The durable verdict records both attestations and its operator evidence. A node lease or recovery-head change does not cancel an already-running backend write; a disconnect or matching aggregate count does not prove quiescence or whether the operation landed. A local in-flight sender still prevents resolution even when the operator attests quiescence.

A foreign entry includes `owner_node` as 16 lower-case hexadecimal characters, so its sender can be identified without JSON integer rounding. Foreign inspection is read-only. Explicit resolution can adopt its selected custody under the new node only after both quiescence attestations; ordinary replay never adopts another live node's operations. Handover of an already definitive outcome preserves that outcome and its original audit; an opposite verdict is refused. A journal ownership change never proves that a backend call stopped.



The Store confirms the durable, attributed verdict before the kernel can repost retained work or
release a dependent negative correction. Retrying the same resolution returns its durable outcome;
cancelling an HTTP request does not cancel a verdict already being recorded. No short-lived HTTP
idempotency cache authorizes a second posting. Until an explicit verdict is durable, the original
sent operation stays retained and is never automatically replayed with a fresh operation id. Fresh
positive usage can continue; a dependent negative correction stays retained. Money continues to be
the raw ledger counts priced against their historical rate cards.

The ledger views and audit-chain reads:

| Operation | Path | Scope |
| --- | --- | --- |
| `GetLedgerTotals` | `GET /api/v1/admin/ledger/totals` | `read-only` |
| `GetLedgerCheckpoints` | `GET /api/v1/admin/ledger/checkpoints` | `read-only` |
| `GetLedgerReconciliation` | `GET /api/v1/admin/ledger/reconciliation` | `read-only` |
| `GetLedgerMigration` | `GET /api/v1/admin/ledger/migration` | `read-only` |
| `GetLedgerRateHistory` | `GET /api/v1/admin/ledger/rate-history` | `read-only` |
| `GetAuditHead` | `GET /api/v1/admin/audit/head` | `read-only` |
| `GetAuditRange` | `GET /api/v1/admin/audit/range?from=&to=` | `read-only` |
| `GetAuditKeys` | `GET /api/v1/admin/audit/keys` | `read-only` |

Every one is a read and takes exactly what `GET /api/v1/admin/usage` takes — the same credential,
presented the same way. Money figures in these views come back as **decimal strings** (decimal
integers, no fraction), not JSON numbers: the ledger keeps them in 128-bit integers; binary64
client numbers are exact only through 2^53, so a busy day's nano-unit total would lose digits in a
binary64 client. Existing Count fields remain exact scale-6 JSON numeric tokens and require lossless parsing.

The unit of each figure in the ledger views (every money field of the whole admin API and its
unit is listed in [Money fields and their units](#money-fields-and-their-units)):

- `GET /ledger/totals`: each row is one key's all-time bucket (`lane` and `provider` are empty
  strings). `priced_nanos` is in **nano-units** of the cost unit (1e-9 of it) and `priced_micros` in
  **micro-units** (1e-6). This node derives `priced_nanos` from the bucket's micro-unit figure
  (the one truncation to whole micro-units, below) multiplied by 1000, so `priced_nanos` is always a
  multiple of 1000 and `priced_micros` is exactly `priced_nanos / 1000`. A bucket whose counts a
  present card refuses to price is not a row: it is listed in `refused`, with `dimension`
  `nano-units`.
- `GET /ledger/checkpoints` and `GET /ledger/reconciliation`: the shapes the document describes
  carry money figures (the checkpoint cells `budget`, `drawn`, `released`, `settled`, `open_holds`,
  `open_slice_remainders`, `adjustments`, `unreconciled`, `overdraft_carried_in`,
  `overdraft_carried_out`, `cross_window_transfers`, `disputed`; the residual's `accounted`,
  `drawn`, `amount`). Each is a decimal integer string in the unit the cell's `dimension` names,
  and the only money dimension this node names anywhere is `nano-units`. **This node never fills
  them:** `/ledger/checkpoints` always answers `{"checkpoints":[]}`, and `/ledger/reconciliation`
  answers `discrepancies: []` always, with `holds` false exactly when `refused` is not empty.

With one `Idempotency-Key` header (1–128 ASCII graphic bytes), `POST /adjust` selects the durable exact-Count action profile. Per-class deltas accept decimal strings (preferred for new clients) or lossless JSON numeric tokens, within signed i128 scale 6. The same actor/action and exact body bytes replay one retained outcome across restart; changed bytes return `idempotency_mismatch`. Claims and receipts do not automatically expire or recycle. Without the header, the legacy signed-integer request remains `nonretryable_without_idempotency_key`.

The action response is `{operation_id,operation:"adjust",actor,target,fingerprint,reason_hash,effect,applied,retry:"same_action_only",recovery,count_scale:6,receipt_durable}`. It does not echo counts or the free-text reason. `effect` is `applied`, `not_applied` or `unknown`; unknown is HTTP 409 and requires `reconcile_ledger_recovery`. Known refusal may also use this outcome body at HTTP 400, so do not assume every non-2xx body is the generic Error envelope. The reason must be nonblank and at most 4096 UTF-8 bytes. `receipt_durable: false` means final receipt settlement was not confirmed; a later process may see the retained unknown receipt and must reconcile before another action.

`POST /api/v1/admin/adjust` corrects a recorded unit's **counts** — a signed whole delta per
billable class on the key's counts for one lane — never a money figure; what the unit costs stays
its counts x the card in effect at the unit's own time. The body names the key, the lane, the
rate-card history `entry` the counts were priced with, and the unit's **`card_epoch_ms`** (its
arrival instant): the correction lands where the unit was ledgered — in each budget window, card
entry segment and metering day holding that instant — never in the window or card current when the
correction is made. It fails closed: a future arrival epoch, an epoch no card entry covers, an `entry` other than the one
the unit's counts were dated with, a window that no longer holds the counts a downward delta moves,
or a count taken below zero is refused `400 invalid_request` with a message saying why, and nothing
is applied. The body also names the member set the unit was dispatched through, under the scope kind
its plane declares (the llm plane's **`pool`**), and it is
required: a set-scoped group budget for that set takes the correction as well as the group-wide
budgets, so `/groups/{name}/usage` and the `/metrics` bucket gauges agree with `/admin/usage`
afterwards. A missing member set, or one this node has not configured, is refused `400 invalid_request`
with a message naming the fault. `POST /api/v1/admin/ledger/amend-rate-history` appends a correction to the dated
rate-card history, attributed to the authenticated admin principal (it carries no signature). The
body takes `effective_from` and `effective_until` (epoch milliseconds; the window must be closed
and both ends must be UTC midnight, with the exclusive end no later than the request's arrival)
and a nonblank `reason`, all required, plus `rates[]`
(`{lane, class, micro_per_unit}`), `per_request_fee` and `plane`; it must correct at least one rate
or the fee, and a body carrying `currency` is refused. Each corrected rate's `micro_per_unit` is a
decimal in micro-units per unit, and it must be exact to one nano-unit (a multiple of `0.001`): the
card holds integers, and a finer figure is refused `400 invalid_request` rather than rounded.
`micro_per_unit` is a JSON number, read from its decimal text (not through a binary double). The
correction's `per_request_fee` is a JSON integer in **minor units** (hundredths of the cost unit),
never negative; `plane` names the plane registry key (for example `llm`) whose own request fee it
corrects, and is refused without `per_request_fee`. Absent `plane`, the fee is the flat fee, which
only a 1.5.5 history card holds; a card whose request fees are its planes' refuses that. The
correction changes only what it names: the card in force for the window keeps every other rate,
every other plane's card and its fees unless the correction names a fee. A lane spelt `<plane>\u001f<lane>` corrects that plane's card. A window
that two cards price (a config apply or an earlier correction lands inside it), or a cell on a plane
with no card of its own, is refused `400 invalid_request` and nothing is recorded: split the
window at the boundary and submit each part. The verb honors an `Idempotency-Key` header
(per-principal, about 10 minutes): a retry with the same key and the same body is answered the
first answer, marked `idempotent-replayed: true`, and appends nothing, also when a newer correction
has landed since, so a retry never re-asserts the older rates over it. The same key with a
different body is refused `409 conflict` (`idempotency_mismatch`), and a retry while the first is
still running `409 conflict` (`idempotency_in_flight`). Send a key with every correction.

### Reading the rate-card history: `GET /ledger/rate-history`

`GET /api/v1/admin/ledger/rate-history` reads back what the configuration and
`amend-rate-history` wrote: the dated rate-card history, one row per entry. With these rows and
the ledger's counts a reader recomputes every spend figure itself: spend is the card in force at
the count's instant times the count. It is a ledger view: `read-only` scope, the same credential
`GET /usage` takes, and it mutates nothing.

**A card prices an instant from its start, inclusive, to its end, exclusive.** An instant exactly
at an entry's start is priced by that entry. Of the live entries whose window covers an instant,
the one with the highest `key` (the one written last) is the card in force.

Each page reads the history **from the store**, never from this node's copy of it (a node's copy
is refreshed every few seconds), so every node answers the same rows for the same store state.
Rows come in `key` order, which is the order the entries were written in. Pages work as every
other admin list: `?limit=` (default 200, at most 1000) and `?cursor=` (the previous page's
`next_cursor`, which is `null` after the last row); a malformed cursor is `400 malformed_cursor`
and a cursor of another list is `400 cursor_mismatch`. `generation` is the store generation of the
history the page was read at, as decimal text: it moves with every write to the history by any
node, so pages with different `generation` values were read from different histories (start again
from the first page). There is no `ETag`, as on `GET /records` and `GET /audit`. A node whose
history is not loaded answers `503`.

| Field | Meaning |
| --- | --- |
| `key` | The entry's identity: 40 lowercase hex digits, the same on every node and after every restart |
| `entry_id` | The id the ledger files counts priced by this entry under (24 hex digits: the first 12 bytes of SHA-256 of `key`) |
| `effective_from_ms` | The start of the entry's window, inclusive, milliseconds since the epoch. A configuration entry starts when its activation was authorized |
| `effective_until_ms` | The end of its window, exclusive, milliseconds since the epoch. Absent: open-ended. A configuration entry is stored open-ended and the next one written ends it |
| `authored_from_ms` | The start the writer stored, before an activation moved it |
| `in_force` | The spans `{from_ms, until_ms}` (start inclusive, end exclusive; `until_ms` absent means open, the card in force now) in which this entry IS the card in force under the rule above. The spans of all entries never overlap. After a configuration change the first entry's span ends at exactly the second's start |
| `voided` | The entry prices nothing. Its id stays known |
| `written_as` | `configuration` or `correction` (written by `amend-rate-history`) |
| `author` | As stored: `opening`, `change`, `amend` or `migrated` |
| `actor` | Who wrote it, as stored. A correction stores the authenticated admin principal that submitted it. A configuration entry stores where it came from (`boot of node <id>`, or `a configuration change`); it names no principal |
| `writer_node` | The writing node's durable id, 16 lowercase hex digits |
| `appended_at_ms` | When the entry was written, milliseconds since the epoch |
| `base_key`, `set_fields` | The entry it extended, and the card fields that changed from it |
| `correction` | For a correction: `{from_ms, until_ms, reason_sha256}`, its window and the SHA-256 of its reason, as stored. No correction carries a signature: no admin verb takes an operator signature |
| `migrated_from` | For an entry copied from a node's journal: `{node, node_seq, opening}` |
| `envelope` | The entry's stored correction envelope, hex, when it has one |
| `rate_card` | The whole rate card (below) |

Every money figure in `rate_card` is a decimal string, never a JSON number:

- `per_request_fee_minor`: the flat per-request fee, in **minor units** (hundredths of the cost
  unit the card is priced in; `GET /usage` names that unit in `currency`).
- `cards[]`: the flat card (`plane` null) when the entry holds one (a 1.5.5 history entry),
  then each plane's own card. Each lane has `lane`, `rate_card_lane` (the lane as the whole card
  keys it: `<plane>` U+001F `<lane>` for another plane's, the spelling `amend-rate-history`
  takes) and `rates[]`. A plane with no card in `cards` is not priced by the entry; a card that
  names no lane refuses to price that lane.
- `rates[]`: `class`, `micro_per_unit` (the rate as stored, in **micro-units of the cost unit per
  unit of the class**, exact decimal text that reads back to the stored figure exactly) and
  `nanos_per_unit` (the rate the card prices with, in **nano-units of the cost unit per unit of the
  class**; `nanos_per_unit` = `micro_per_unit` x 1000, an integer). `null` means the stored figure
  is finer than one nano-unit (more than three decimal places of micro-units) and the card holds
  that class **unpriced**: it is never rounded and never read as zero. See "A rate finer than one
  nano-unit" below. A class the lane does not list is unpriced.
- `plane_fees[]`: each other plane's `per_request_minor` and `per_session_minor`, in **minor
  units**.
- `measurements[]`: plugin measurement rates by `kind` and `namespace`, with the same `rates[]`.

Recomputing a spend figure: a count the ledger filed under `entry_id` E at instant t is priced by
E's card, unless a correction written after E (a higher `key`, `written_as: correction`, not
voided) covers t; then the highest-keyed such correction prices it. A billable request's flat fee
is found the same way. The arithmetic, exactly (a client that follows it matches the engine to the
last digit):

1. **A line** is `count x nanos_per_unit`, in nano-units of the cost unit. A count is an exact
   decimal with at most six fractional places, so the product has up to six fractional places of a
   nano-unit. **Nothing is rounded per line, per event, per record, per class or per plane**:
   keep every line at full precision (an integer count-in-millionths times the integer
   `nanos_per_unit` is exact in a 128-bit integer).
2. **Fees** join the same sum, unrounded, as lines of their own. One minor unit is 10^7
   nano-units, so a request's flat fee is `per_request_fee_minor` x 10,000,000 nano-units per
   billable request, and a plane's `per_request_minor` and `per_session_minor` are
   10,000,000 nano-units per minor unit per billable request or per opened session. A fee is added
   before any truncation, so it makes no difference whether it is summed before or after.
3. **One truncation, at the end, toward zero, of the figure being reported** (never half-up, never
   half-even; the admin reads apply no tier multiplier): the full-precision sum is
   divided by 10^6 for a nano-unit figure, 10^9 for a micro-unit figure, 10^13 for a minor-unit
   figure. Which sum a figure covers depends on the endpoint (see the table below): a `/records`
   row truncates each record to whole nano-units; a `/usage` figure truncates the sum of all the
   rows it covers (the total, a model, a key, `others`, one class) to whole micro-units.
   Truncating the parts and adding is not the same as adding and truncating: two keys of 0.5
   micro-unit each are `0` and `0` as keys and `1` as the total.
4. **A class the card holds unpriced is a refusal, not a zero** (below).

Worked example. A lane's card is `input` 0.012 micro-units per token (`nanos_per_unit` 12), and
`per_request_fee_minor` is 1. One request: 1,234 input tokens, one billable request.

- line: 1,234 x 12 = 14,808 nano-units
- fee: 1 x 10,000,000 = 10,000,000 nano-units
- sum: 10,014,808 nano-units, so `GET /records` `spend_micros` is `"10014.808"` (micro-units, the
  sum truncated to whole nano-units, written as micro-units with up to three decimals)
- the day's `GET /usage` `spend_micros`, if this is the only traffic: 10,014,808 / 1,000 = 10014
  micro-units (truncated; the 0.808 is dropped)
- the key's `spend_cents`: 10,014,808 / 10,000,000 = 1 minor unit

A fractional count: 0.5 of a unit of a class at 3 nano-units per unit is 1.5 nano-units. `/records`
serves `0.001` micro-units for it (1 nano-unit: the half nano-unit is dropped). Take 667 such
records in one day: their counts sum to 333.5 units, the exact sum is 1,000.5 nano-units, and
`/usage` serves 1 micro-unit; the 667 `/records` figures add to 0.667 micro-units. So the sum of the
day's `/records` `spend_micros` figures can be lower than the day's `/usage` figure by the
nano-unit parts the records dropped (less than one nano-unit per record). With whole counts (the
usual case) no part is ever dropped, and the sum of the `/records` figures equals the exact sum
that `/usage` truncates to micro-units. The two can also differ for reasons that are not rounding:
`/usage` includes counts moved by `adjust`; `/records` does not.

**A rate finer than one nano-unit.** The card is integers: nano-units per unit. A configured or
corrected rate that is not a whole number of nano-units is refused where it is configured, never
rounded: `amend-rate-history` answers `400 invalid_request`, and a configuration whose rate
under `units:` is finer than one nano-unit (more than three decimals of micro-units) or past about
1.8e16 is invalid. A `null` `nanos_per_unit` is therefore only a stored rate that was not refused at
entry. The card holds that class as an unpriced cell, and a count of it cannot be priced: it is
neither zero nor rounded. `GET /usage` for a day with such a row answers `409 unpriced_class` (a
range read, `from`/`to`, does not refuse: the cell that holds the row is served with
`priced: false` and `spend_micros: null`). `GET /records` serves that record with `priced: false`,
`spend_micros: null` and `priced_by: null`: no total is served for a record with an unpriced class,
and the record's other classes are not priced into a partial figure.

These money-governance verbs are not part of the verb table (`set_operator_key`,
`set_escrow`, `set_dual_control`, `set_overdraft_ceiling`, `set_dispute_max_age`, `resolve_dispute`,
`resolve_slice`, `export_keyset`, `approve`) are not in the closed verb table at all: their paths
answer exactly what a path the node does not have answers (`404 not_found`, no audit row), and the
OpenAPI document does not describe them.

These paths are served by the composition root's own loop. A node built without it answers them
exactly as it answers any other path it does not have — the same `404` envelope, no hint that the
operation exists elsewhere.

### Money fields and their units

The cost unit is whatever the operator priced the rate cards (`pools.rate_card` and each plane's `rate_card`) in (`GET /usage` names it in
`currency`). Its scales: 1 **minor unit** = 1/100 of the cost unit (called "cents" in some field
names) = 10^4 **micro-units** = 10^7 **nano-units**; 1 micro-unit = 10^3 nano-units. The rate card
holds rates in whole nano-units per unit. A count is an exact decimal with up to six fractional
places. "Truncated" means toward zero, once, from the exact sum (see the arithmetic under
[Reading the rate-card history](#reading-the-rate-card-history-get-ledgerrate-history)).

| Endpoint | Field | Unit | On the wire | Exact or rounded |
| --- | --- | --- | --- | --- |
| `GET /usage` | `total`, `by_member[]`, `by_key[]`, `others`: `spend_micros` | micro-units | JSON integer | truncated, from the exact sum of the rows that figure covers (so `total` can exceed the sum of `by_key[]` + `others` by whole micro-units) |
| `GET /usage` | the same objects' `classes{}.cost` | micro-units | JSON integer | truncated from that class's own exact sum, apart from `spend_micros`: the class costs need not add up to `spend_micros` |
| `GET /usage` | `observations[].spend_micros` | micro-units, up to three decimals (whole nano-units) | decimal string | exact: the committed settlement, never repriced |
| `GET /usage` range mode (`from`, `to`) | `items[].usage.spend_micros`, `items[].usage.classes{}.cost` | micro-units | JSON integer; `spend_micros` is `null` when `priced` is `false` | truncated, as the single-day read |
| `GET /records` | `items[].spend_micros` | micro-units, up to three decimals (whole nano-units) | decimal string, or `null` when `priced` is `false` | truncated to whole nano-units, once per record |
| `GET /keys/{id}/usage` | `spend_cents` | minor units | JSON integer | truncated |
| `GET /groups/{name}/usage` | `buckets[].spend_cents` | minor units | JSON integer | truncated |
| `GET /groups/{name}/usage` | `buckets[].budget_cap` | minor units | JSON integer | exact (the configured cap) |
| `GET /groups/{name}/usage` | `buckets[].budget_remaining_cents` | minor units | JSON integer | exact: the cap less `spend_cents`, never below 0 |
| group limit views | `limits[].amount` when `metric` is `budget` | minor units | JSON integer | exact (the configured cap) |
| `GET /ledger/totals` | `rows[].priced_nanos` | nano-units | decimal integer string | the micro-unit figure (truncated) x 1000: always a multiple of 1000 |
| `GET /ledger/totals` | `rows[].priced_micros` | micro-units | decimal integer string | truncated |
| `GET /ledger/checkpoints` | the cells' `budget`, `drawn`, `released`, `settled`, `open_holds`, `open_slice_remainders`, `adjustments`, `unreconciled`, `overdraft_carried_in`, `overdraft_carried_out`, `cross_window_transfers`, `disputed` | the unit the cell's `dimension` names (`nano-units` is the only money dimension this node names) | decimal integer string | exact; **never served by this node** (`checkpoints` is always `[]`) |
| `GET /ledger/reconciliation` | `discrepancies[].residual.accounted`, `.drawn`, `.amount` | as the checkpoint cells (nano-units) | decimal integer string | exact; **never served by this node** (`discrepancies` is always `[]`) |
| `GET /ledger/rate-history` | `card.per_request_fee_minor` | minor units | decimal integer string | exact |
| `GET /ledger/rate-history` | `card.plane_fees[].per_request_minor`, `.per_session_minor` | minor units | decimal integer string | exact |
| `GET /ledger/rate-history` | `rates[].micro_per_unit` | micro-units per unit of the class | decimal string (no exponent) | exact, as stored |
| `GET /ledger/rate-history` | `rates[].nanos_per_unit` | nano-units per unit of the class | decimal integer string, or `null` (unpriced) | exact |
| `POST /ledger/amend-rate-history` | request `per_request_fee` | minor units | JSON integer, never negative | exact |
| `POST /ledger/amend-rate-history` | request `rates[].micro_per_unit` | micro-units per unit of the class | JSON number, read from its decimal text; at most three decimals | exact (finer is refused) |
| The configuration file (and `PUT /config/settings` `document_patch`) | `pools.fees.per_request`, `pools.fees.per_session` (a plane's own `fees:`) | minor units | JSON integer | exact |
| The configuration file (and `PUT /config/settings` `document_patch`) | `pools.rate_card.<lane>.units.<class>` | micro-units per unit of the class | JSON integer, or a decimal string | exact (finer than a nano-unit is refused) |

The `amend-rate-history` answer, and `GET /ledger/migration`, carry no money figure.

---

## What you can read

### Server & topology

| Endpoint | Returns |
|---|---|
| `GET /info` | This node's identity, readable by every admin credential: `version` (informational), `api_revision` (the admin API document revision this engine serves; see [The API revision](#the-api-revision-get-info-api_revision)), `build` (what this binary was compiled with: `auth_modules`, the auth modules baked in, the built-in `keys` first; `hook_plugins`, the name of every linked hook plugin row, empty in a default build because hooks ship as native images loaded from the plugins directory; `weighted_floor`, always `true`), `deployment_id`, `node_id`, `incarnation` (the join-id term: a random 128-bit process generation, stable across reloads), `started_at_ms` (epoch milliseconds of process start; a changed value means a new process), `config_generation` (the durable config generation), `config_digest` (the lowercase hex SHA-256 of the canonical, key-sorted JSON of the generation's sanitized configured view, the projection `GET /config/settings` `configuration.values` serves: a secret enters only as its reference or presence, never its value, so the digest is unchanged by a reload of the same configuration or a rotated secret behind the same reference and changes with any section; equal to `GET /config` `config_digest`; null when the generation captured no view), `warnings[]` (`{code, message, since_ms}`; `overlay_ignored` when the process was booted with `--config-only`), `readiness` (`{ready, reasons[]}`, judged from the same inputs `GET /readyz` reads: `ready` is true exactly when `/readyz` answers 200 and `reasons` is empty; each reason is `{code, since_ms}`, `code` a catalogued diagnostic `BUSBAR-nnnn` (for example `BUSBAR-5053` no usable lanes, `BUSBAR-8030` governed admission paused, `BUSBAR-9027` stopping), an extensible set a client treats as not ready when it does not know the code, and `since_ms` the epoch milliseconds the condition began; read this in place of the `/healthz` or `/readyz` body text) and `crypto` (`{validated_mode, validation}`: `validation` is the linked crypto backend's validation statement, a certificate reference, or null, and `validated_mode` is true only when it is stated), and, when `auth.signing_key` is configured and `incarnation` is not null, `engine_identity` (`{identity, public_key, observed_at_ms, signature}`): the proof of the identity this engine holds across restarts. `deployment_id` is a Store row (a memory Store draws a new one on every restart, and any engine can state any value), so a client that must tell a restart from a different engine pins `identity` instead. The key is Ed25519 with seed SHA-256(`busbar/engine-identity/v1` followed by the 32-byte `auth.signing_key` secret): the same on every restart and on every node sharing the key, changed by rotating the signing key. `identity` is the lowercase hex SHA-256 of the raw 32-byte `public_key` (hex); `signature` (hex) signs the UTF-8 statement `busbar-engine-identity/v1`, `deployment_id`, `node_id`, `incarnation` and `observed_at_ms` (decimal epoch milliseconds, one clock reading per read) joined by `\n`, an absent `deployment_id` or `node_id` written empty, no trailing newline. A client verifies the signature, checks `identity` against `public_key` and the statement's values against the read, and refuses a proof not newer than the last one it accepted. It names no topology and no crypto module: the crypto backend's name, module version and contract version are the `core/process` state `crypto` (`{backend, module, api, validated_mode, validation}`, `GET /kinds/core/instances/process`), the node lease rows are the `core/process` view `nodes`, counts come from `/kinds`, whether API config changes survive a restart is the `core/durability` state `store.persistence`, and the `/kinds` ETag is the discovery revision |
| `GET /whoami` | The caller, as the admin chain identified it: `principal` (`key:<id>` for a key), `credential` (`kind` is `operator`, `key` or `identity_provider`, plus `id`, `provider` and `expires_at`, each `null` where it does not apply), `scope` (`read-only` or `full`, `null` when the credential earns neither), `verbs` (every closed-table verb the caller may call, sorted) and `verbs_all`, `require_if_match` (whether mutations must carry `If-Match`), and `rate` (the `read`, `config`, `crud` and `plugin_inspect` budgets, each `{limit, window_s, remaining}`; `read.limit` is `0` because reads are not metered). Any identified admin credential may read its own identity, whatever verbs it holds. `read-only` scope, mutates nothing |
| `GET /records` | The node's per-unit records: the sealed audit chain, one record per unit, oldest first, as a feed. Response `{source, items, next_cursor, complete}`; `next_cursor` is always a string (round-trip it as `?cursor=`) and `complete: true` means the page reached the newest sealed record. Without a cursor the feed starts at the oldest retained record. `?limit=` (default 200), `?wait=<seconds>` (hold the request open when the page would be empty and caught up), `?from_ms=` (a seek to the first record whose `arrived_at_ms` is at least that, ignored with a cursor), `?to_ms=` (only records arriving before it), and exact-match filters `kind`, `instance`, `key`, `group`, `provider`, `target`, `outcome`, `reason` and `unit`. A record names no plane fact of its own: what its plane declared its records carry (the plane's `/kinds` row lists them in `record_attributes`, a JSON Schema whose `properties` are the names; the llm plane declares `model`, the member that served the unit, and `pool`, the pool the request named) is under the record's `attributes`, each the plane's text, and `attr.<name>=<value>` is the exact filter on one of them (several may be given, each once). An `attr.` name no registered plane declares, or that the `kind` filter's plane does not, is `400 invalid_request` with `details.attribute`; `model=` and `pool=` are not filters. A request scans at most 10000 sealed records, so a filtered page can be short or empty and still carry a cursor that continues. Records are per node (the `core/process` view `nodes` lists the nodes): a cursor from another node is `400 cursor_mismatch` (`details.cursor_node_id`), an unretained position is `410 cursor_expired` (`details.oldest_available` resumes), and a node that binds no audit chain answers `404 not_found`. Spend is priced at read time by the rule `GET /usage` uses: `spend_micros` is the unit's spend in **micro-units** of the cost unit, a decimal string with at most three decimals (it is the exact sum of the unit's lines and fee, truncated once to whole nano-units, then written in micro-units), or `null` with `priced: false` when a class the unit used is unpriced on its card or its card entry cannot be found; `priced_by` is the entry that priced it. The sum of a day's `spend_micros` figures can differ from `GET /usage` `spend_micros` for the same day (see the rounding and `adjust` notes under [Reading the rate-card history](#reading-the-rate-card-history-get-ledgerrate-history)). A unit that did not complete carries `reason {stage, code, class}` (`code` is the reason code, `class` is `client`, `policy`, `upstream` or `engine`); when a hook vetoed it, `reason.hook` also names that hook by the key the deployment configured it under, and the member is absent for a unit refused by anything else (a limit, authentication, a budget), for a hook that ran and let the unit through, and for a hook that failed. `read-only` scope |
| `GET /kinds/core/instances/routing` | Routing configuration (`config.models`, `config.providers`, `config.pools`); its view `pools` serves one row per pool member: `pool`, `model`, `provider` (the provider the member's model lane routes through, read from the same running lane as `model`; a client does not need to join the model catalogue), then the member's **live** status: `usable` + `cooldown_remaining_seconds` (breaker), `available_concurrency`, `inflight`, `latency_ms` (EWMA), `ok`/`err` tallies, `dead`, and `trip_count` + `last_trip_at`. `last_trip_at` is a `time` field: **epoch milliseconds** (Unix time in milliseconds of the most recent Closed-to-Open breaker trip on that lane; `null` = never tripped). It is the whole-second reading the breaker took, times 1000, so it always ends in `000`. (The pool-member status the view is built from holds epoch **seconds**; the view multiplies it by 1000 before serving it.) |

The `core/process` view `nodes` (`GET /kinds/core/instances/process/views/nodes`) lists every node the Store holds a lease row for: `node_id`, `role` (`writer` or `replica`), `state` (`live`, `lost` or `stopped`), `started_at_ms` and `last_seen_at_ms`, so a client can prove it reads the whole deployment.

### Hooks & plugins

| Endpoint | Returns |
|---|---|
| `GET /hooks` | The hook registry: each hook's `kind` (tap/gate), transport, access grants (`prompt`/`user`), `priority`, `on_error`, `timeout_ms`, `settings_keys` (key names only, never values), whether it's globally wired, and its SELECTION scope: `groups` (which callers, empty = all) and the stage pair below |
| `GET /hooks/{name}` | One hook's definition |
| `GET /hooks/{name}/health` | Best-effort reachability of a forwarding hook's sidecar (a short-timeout connect probe against its configured `settings.url`; `reachable` is `null` for an in-process `kind: hook` plugin with no external endpoint, with a `detail` note). Never fires the hook |
| `GET /hooks/{name}/schema` | The settings schema from the configured hook’s plugin registry entry. Returns `{name, schema}` with `schema: null` when no usable declaration is available |
| `GET /hooks/{name}/status` | The hook’s desired settings metadata and metrics recorded by core. `desired` carries settings key names and the config version. Native hooks do not echo running settings, so `reported` and `drift` are `null`, `drift_keys` is empty, and `note` explains why. `source` is `live`. The same status shape appears in `GET /hooks?include=status` |
| `POST /tools/{name}/connect` | **Fetch a registered MCP server's LIVE tool list, hash it per tool, and record the observation.** This is what gives the dispatch gate something real to compare against: with no observation it compares the operator's approved digest against the `schema_hash` the operator wrote in config, which is intent compared with itself and cannot notice an upstream changing its schema underneath. Answers the derived trust state (`pending` \| `approved` \| `quarantined` \| `suspended` \| `error`), the changes queue (`added` / `changed` / `removed` / `pin_changed`), and every capability's standing status. **Approves nothing.** Adopting what was seen is a separate operator act, so a poisoned tool list cannot be adopted by the same call that fetched it. A refresh that lands a drift is still `200`; the drift is in the body, and the server stops serving until it is worked. `full` scope, audited, config-class rate budget |
| `GET /tools/{name}/changes` | The changes queue for one MCP server, DERIVED from the last observation and the current approval. Contacts nothing, so it is safe to poll. Same body as `connect` |
| `GET /tools/{name}/health` | Whether one MCP server currently serves (`serving`), its derived `state`, whether it has ever been `contacted`, the last `failure`, and how many tools the last observation carried |
| `POST /agents/{name}/connect` | **Fetch a registered A2A agent's card, verify it against the operator's out-of-band trust root, and report what it found.** This is the verb that captures a sighting for a human to approve. Answers the derived trust state, the changes queue, and the **canonical card fingerprint**: the one string the approval below must name. **Grants nothing and writes nothing**: it is a preview, and a preview never reports `approved`. A card that cannot be fetched or cannot be authenticated is still a `200` with `state: error` and the reason in `failure`; the request succeeded, and what it found is that the endpoint cannot be trusted. `full` scope, audited, config-class rate budget |
| `POST /{term}/{name}/approve` | **Approve the item a running plane sighted at one of its members, at the fingerprint the operator has SEEN.** `{term}` is the root config term the plane declares (`agents` for the agents plane, so an agent is approved at `POST /agents/{name}/approve`); core names no plane and no item. Body: `{"fingerprint": "…"}`, exactly as the plane's sighting (for an agent, `connect`) reported it. The fingerprint must equal the item's current sighting: an item that changed since it was read is `409 reviewed_digest_stale` and nothing is approved, so an approval is always a statement about a document a human actually read. A member with no sighted item under the term is `404`; a name that names more than one sighted item key (two instances of the plane, or two items) is `409 state_conflict`: approve the key through `POST /trust/approve`. A registration whose `pin.mechanism` is `unpinned` has no authenticity root and is refused: registrable, inspectable, never approvable. The approval is the KERNEL's: the verb approves the item's trust key `<instance>/<name>/<item>` on the kernel's trust book, the same decision `POST /trust/approve` makes, and the book keeps it across a config apply and a restart. A fronted member serves only while its key is approved. `full` scope, audited (`member_approve`, or `trust_approve` once the book decided), config-class rate budget |
| `GET /plugins?type=auth\|hooks\|store\|secret\|export\|plane\|transport` | Catalog for one required type. `hooks` retains its configured hook/ranking summaries and adds installed hook artifacts; all seven types include their applicable linked or installed rows. Linked stores come from this distribution, without a hard-coded default. Artifact rows include `file`, optional `archive_sha256`, `version`, `publisher`, `interface_version`, validity/trust, and `schema_url`/`schema_error`. The archive digest identifies the complete current disk file; it does not assert that those bytes are already loaded. `has_schema` tracks a published schema reference, including a malformed legacy schema reported separately. Catalog inspection never executes a dropped artifact. The canonical Statement schema takes precedence over the legacy manifest field |
| `POST /plugins/inspect` | STATELESS preview of a candidate plugin tarball (`read-only` scope, with its own `plugin-inspect` rate bucket, see above). Body: same shape as `POST /plugins` (`{file, tarball_b64}`; `file` unused, since nothing is written). Verifies the signature, parses the manifest, and returns the SAME response shape as `GET /plugins/{file}/schema` plus `name`/`version`: `{name, version, kind, schema, schema_error, trust, source: "manifest", restart_required_default}`. `trust` may be `"rejected"`. An untrusted candidate is REPORTED, not refused (the point is previewing what a not-yet-trusted plugin would need without ever installing or executing it). Never writes to `plugins.dir`, never conflict-checks against the installed set. Call this before `POST /plugins` to preview, or after downloading a candidate from a third-party release page before deciding whether to trust it |

**Hook stages:** write `phase: [response]` to select one stage, or list several stages.
Admin hook definitions require `module`. Omitting `phase` selects the four core stages: `request`, `candidate`, `routing` and `response`. The `plugin` and `at` keys are refused.

| Field | Meaning |
|---|---|
| `phase` | The configured stage list. An empty list selects the four core stages. |
| `fires_at` | The effective stage set in pipeline order, computed by the runtime firing predicate. |

Hook readback has no `at` field. A non-empty phase list selects exactly those stages;
an empty list selects `request`, `candidate`, `routing`, and `response`.

No hook read ever includes a secret. A hook's `settings:` bag is a `SecretRef` carrier by design
(Busbar resolves it before every `configure` push) and an operator may also write a literal
credential there, so every hook read projects `settings_keys` (the sorted key names) and never the
values. The values are readable only where they are writable: the config file and the config
overlay.

### Auth posture

| Endpoint | Returns |
|---|---|
| `GET /auth` | The ingress auth chain (module names) + the upstream-credential mode (`own`/`passthrough`) + whether the front door is open |
| `GET /admin-auth` | `{configured, modules}`: which modules guard the admin surface itself (the same resource `PUT /admin-auth` writes) |

Module names and modes only, never a token.

### Config, versions & audit

| Endpoint | Returns |
|---|---|
| `GET /config/tree` | Whole configuration under the secret rule (`read-only`). `view=effective` (default) reads the resolved generation, including plugin/plane sections and process inputs; only `layer=merged` is accepted for that view. `view=declared` reads the file and Store overlay with `layer=base`, `overlay`, or `merged` (default, both side by side). `section=<dotted key>` narrows the result (`404` if absent). Secret positions expose presence/reference metadata, and digests cover the projected values. Carries the config-plane ETag |
| `GET /operations/{key}` | The caller's own router-layer idempotency record by `Idempotency-Key` (`read-only`): state `in_flight`, `applied`, or `rejected`, HTTP status, request digest, timestamps, config generation and retained response. Invalid or unknown keys return `404`; an unavailable Store returns `503`. Only the principal that sent an operation reads it, at every scope: a `principal` query naming the caller is the same read, and one naming any other principal is refused `403 forbidden` with reason `foreign_principal` (no scope named, no `WWW-Authenticate` challenge, the same answer for a known and an unknown key), even for a full-scope caller. The six self-idempotent verbs described below keep their own records separately |
| `GET /config` | The effective running config as one redacted snapshot for drift detection. It carries `version`, `config_generation`, `config_digest` (the same digest as `GET /info`, null if the generation captured no configured view), `auth`, `planes`, `providers`, `library`, `hooks` and `global_hooks`. Each `planes` entry is keyed by instance id and matches the `config` served by `GET /kinds/{kind}/instances/{id}`; the models plane's pools and models live in its entry. `global_hooks` is the response field for hooks attached to all member sets, including hooks registered through the API with `global: true`. Carries the config-plane `ETag`. |
| `GET /config/settings` | `settings` contains only desired root-section Store overrides, never implied base-file values. `settings_source` is `desired_root_overlay`; `desired_revision` identifies the exact verified Store document, separately from the installed `config_version`. `desired_status` distinguishes loaded, absent, disabled, unreadable and newer-version overlays. The additive `configuration` field contains a sanitized view captured from the installed generation: its `config_version` is the response's `config_version`, its `config_generation` is the one inside the response ETag (see [the two config counters](#the-two-config-counters-config_generation-and-config_version)). Opaque settings expose key names and explicitly public schema values only. Configured values do not acknowledge physical or asynchronous plugin activation; pending restart paths remain explicit. Hidden and unavailable fields are not empty/default values. Do not round-trip this read as a replacement body |
| `PUT /config/settings` | Three mutually exclusive modes: the root-section body (`security`, `limits`, `advanced`, `health`, `routing`, `listen`, `admin_listen`, `tls`, `admin_tls`, `admin_require_mtls`, `store`) retains its merge semantics; `document_patch` edits the boot document using JSON pointers, as described below; `instance_edit` (`{kind, id, target_revision, edit: {set, remove}}`) edits one discovered instance's settings and requires a strong config ETag in `If-Match` and an `Idempotency-Key`. `rate_card` and `per_request_fee` are not root settings: a root body naming either is `400` (edit `/pools/rate_card` or `/pools/fees` with `document_patch`). Both use Store persistence and atomic generation publication, honor `If-Match`, and refuse locked configuration. The legacy response keeps `settings`; document mode returns `persisted` and `configuration`. `reload_to_apply` identifies boot-bound changes such as listeners, TLS, Store, upstream client settings and router limits. `config.yaml` is never written. The legacy optional boolean `persist` retains its previous no-op meaning; document mode is always durable and refuses `persist:false`. Full scope |
| `GET /audit` | The admin audit log: every mutation *attempt* with its outcome (`applied`/`rejected`), newest first, attributed to the acting principal. Filters: `?action=` (comma-separated; an exact action such as `hook.register`, or a bare noun such as `hook` for every `hook.*`), `?resource=hook:x` (exact match), `?severity=info|warning|error`, `?kind=`, `?instance=`. Every action the engine writes is listed in `components.x-busbar-audit-actions` of `/openapi.json`; the rows a plane names itself (its audit frames, its admin verbs `<audit_kind>.<verb>`, its named maps `<admin_noun>.<verb>`) carry actions the plane declares. Paginated; `?order=asc` reads it as a feed (`next_cursor` always set, `complete` means caught up) and `?wait=` (0 to 30 seconds) holds such a read open for the next row. No secrets. Each entry is hash-chained; its `scheme` names the recipe its `hash` was taken over. Scheme 1 is `sha256(prev_hash\|seq\|ts\|action\|resource\|outcome\|principal)`. Scheme 2, used when `action`, `resource` or `outcome` holds a `\|`, is `prev_hash\|seq`, a zero byte, then `ts`, `action`, `resource`, `outcome` and `principal`, each as an 8-byte big-endian length and its bytes (`ts` as its 8-byte big-endian value). Scheme 3 adds the row fields (`config_generation`, `request_id`, `idempotency_key`, `kind`, `instance`, `sections_changed`, `severity`, `message`, `data`). Scheme 4, which every row written by this release uses, adds `at_ms` (epoch milliseconds of the same instant as `ts`, served on the row) and `unconditional` (the request was admitted on `If-Match: *`, served on the row), then seals the request fields `client_request_id` (the client's own `X-Request-Id`, when valid), `trace_id` (the W3C trace the request arrived in) and `operation_id` (the operation an `Idempotency-Key` request created), each served on the row when present, and reserves `on_behalf_of`, `before_digest` and `after_digest`, sealed absent until a release fills them. Older rows keep verifying under their own scheme. The OpenAPI `AuditEntry.hash` states each recipe byte for byte |
| `GET /config/versions` | Version history metadata, newest first: `version`, `ts`, `principal`, `summary`. Paginated |
| `GET /config/versions/{v}` | One retained version with its full hook-surface snapshot: `{version, ts, principal, summary, hooks, global_hooks}`, hooks projected through the same wire shape as `/hooks`, so one parser covers both. `404` if pruned or never recorded |
| `GET /config/diff?from=&to=` | A structured diff between two retained versions: `{from, to, hooks: {added, removed, changed}}` + a `global_hooks: {from, to}` delta when the wiring changed. `400` for missing/non-numeric params; `404` names *which* version is missing |

The configured public projection additionally includes `auth.role_bindings` (pool grants, group, admin scope, validated verb grants and declared plane grants), preserving absent versus empty grant lists. `pools.definitions` contains explicitly selected typed routing, member, timeout, breaker, failover and affinity values; free-form tag values remain hidden. Model entries expose the current typed model fields. Provider entries add typed health settings, auth-style and metadata-host policy, plus `protocol_override` captured from the authored deployment. `provider_catalog.public` carries the catalog's typed protocol/auth-style/health/policy fields. URLs, paths, credential references, OAuth scope/subject, error-map values and opaque option values remain presence/key-name projections. These are explicit allowlists, not serialization of the root config or the plane's opaque options. A hidden value must be retained by omission from partial edits; it is not an empty input or a removable default.

### Durable document edits

Use `PUT /config/settings` with `If-Match` from the current config ETag:

```json
{
  "document_patch": {
    "set": {"/limits/request_body_max_bytes": 5000123},
    "remove": ["/providers/retired"]
  }
}
```

Paths use JSON Pointer escaping (`~1` for `/`, `~0` for `~`). Objects can be traversed and absent object parents are created. An array index is a canonical zero-based integer naming an existing element; `set` replaces that element or an addressed object leaf within it. Terminal `-` appends one element. Signed, leading-zero, missing and out-of-range indices are refused, as is traversal through `-`. An entire array can still be intentionally replaced. A missing `set` or `remove` means no edits of that kind. Setting null is different from removal. Omission preserves existing values, including hidden credentials. The composed document enters the same parser and validation path as boot; it introduces no plane-specific config vocabulary.

All indices in one request refer to its input snapshot. Sets and appends run first; removals run in descending index order so removing one element cannot retarget another removal. For example, an edit to `/pools/west/members/0/weight` preserves that object's hidden tags; setting `/pools/west/members/-` adds a new complete member, and removing `/pools/west/members/1` removes the input snapshot's second member. A stale `If-Match` or any invalid later operation rejects the complete mutation. Subsequent requests use the current authored indices, not the original file's positions. The Store retains internal ordered stages when needed; clients continue to send only the public `set`/`remove` envelope and may not supply `$stages`.

A persisted patch is bounded to 4096 operations, 1 MiB serialized bytes and pointer depth 128. Safe dominated replacements and source-equivalent edit cycles may compact internally; this does not change the authored result or expose hidden data.

This Store layer sits below existing root, named-map, hook/group and plugin-version overrides. An edit shadowed by one of those overrides returns a conflict identifying the override and installed version. Use that section's existing mutation/reset route rather than assuming the new value took effect. Within one document edit, parent/child and set/remove overlap is refused. Object-only edits retain their existing merge behavior: exact-path edits supersede previous edits, while changing a prior parent edit to child edits requires explicitly resetting that parent. `reset_document_paths` removes every stored operation at each exact named path, including across ordered stages; the remaining stages must still replay and pass validation or the whole request is refused. Unrelated edits and typed overlays remain intact.

The applied response describes an installed configuration generation. Boot-bound paths remain pending until restart; plugin settings are configured intent, not acknowledgement from an asynchronous refresh. Unix uses pinned data runtimes; non-Unix uses a dedicated data scheduler while retaining the bootstrap/control runtime. The bootstrap plugin dispatcher keeps its own worker budget.

The installed-generation readback also includes
`configuration.values.sections.pools.authored`. When `state` is `available`, it records the
current authored routing sequence, separately from the resolved values in `pools.definitions`:

- `definitions.<pool>.members` has `state: absent|null|list`, a JSON Pointer `path`, and ordered
  `entries`. Each entry carries its current `index`, escaped `path`, `model`, `form: bare|object`,
  `declared_fields`, safe typed `values`, and `tags: {state: hidden|absent, count}`. Tag values never
  leave the engine. The typed values are from the unresolved input parser, including its defaults;
  `declared_fields` distinguishes an explicit member override from an omitted value.
- `definitions.<pool>.hooks` preserves the authored list order and spelling: each entry is either
  a bare hook/strategy name or `{strategy: name}`. `pools.authored.hooks` separately describes the
  all-pools attach list. These lists contain public names only and may be used for intentional hook
  ordering edits. Resolved `ordering_strategy`, `ordering_explicit`, and `gates` are not substitutes
  for the authored list.
- `state: unavailable` means there is no authoritative source projection, as with programmatically
  constructed configurations. It does not mean the arrays are empty. The optional projection never
  changes whether the normal boot parser accepts a configuration.

Every authored index belongs to the response's `configuration.config_version` and ETag. Send that
ETag in `If-Match` for a reviewed edit, then use fresh readback after a successful mutation; indices
can change after a removal or reorder. Every nonempty document/catalog edit or reset also compares
the relevant operator source with the exact preprocessed source consumed by the installed generation.
This includes first-list initialization, whole-list replacement/null/removal, ancestor replacement and
reset paths; it is not limited to numeric indices or a fixed list of schema fields. A changed source
or unavailable binding returns `409` without changing the Store or installed generation until an
explicit reload and fresh readback. An unchanged ETag alone cannot authorize editing an unseen
external source change. This binding is private: no source digest or
secret-bearing source text is returned. For an object-form member, editing its weight leaf preserves
omitted fields and hidden tags. A bare member is a complete scalar name: changing it to a rich member
is an intentional replacement of that one entry. Never reconstruct the complete `members` array
from sanitized resolved readback. Missing and null lists remain explicit, so clients can distinguish
creating a list from appending to an existing one.

The same document-mode request can include `providers_patch` with `set`/`remove` paths rooted at catalog entry names, and `reset_providers_paths` to forget exact prior catalog edits. For example, `{"document_patch":{},"providers_patch":{"set":{"/example/base_url":"https://api.example.com"}}}` edits the provider catalog atomically with any config edits. The catalog uses the same parser as `providers.yaml`; neither operator file is written. Catalog edits shadowed by deployment values return a conflict. `providers_file` follows the effective config on reload unless the process has an explicit CLI/environment catalog override; edits shadowed by that override are refused.

The overlay document format remains version 2. A reader that does not understand the internal ordered patch shape refuses it rather than silently ignoring sequence edits. The Store used to find the overlay remains the operator's base Store anchor; a Store change takes effect at restart after that anchor is recovered.

### Metering: `GET /usage`

Usage totals, member rows, key rows, and the optional `others` rollup itemize every ledgered raw
class in `classes`, keyed by the class word the plane declared (an models plane's token words `input`,
`output`, `cache_read`, `cache_write` included, and classes such as `search_units`), each with its
`count` and `cost`. Core serves no token field of its own and no model dimension: a row names the
`member` of the plane's walk kind it was ledgered under, and its `provider`. Classes are disjoint (a
plane's declared parent totals are not repeated). Empty `classes` maps are omitted. Counts are exact JSON
decimal numbers with up to six fractional digits, including quantities beyond 64-bit mantissas.

The fleet FinOps read. Design principle: Busbar exposes the **raw inputs of cost**, not just its own number: every row carries the count of every class it ledgered (each of which prices differently), so a consumer with its own negotiated price catalog reconstructs cost independently.

```json
{
  "window": { "start": 1782950400, "end": 1783036800 },
  "as_of": 1782998113,
  "currency": "USD",
  "total": { "requests": 512, "spend_micros": 1834200,
             "classes": { "input": { "count": 91240, "cost": 273720 }, "output": { "count": 30112, "cost": 451680 },
                          "cache_read": { "count": 402000, "cost": 120600 }, "cache_write": { "count": 12050, "cost": 45187 } } },
  "by_member": [ { "member": "smart", "provider": "anthropic", "classes": { "input": { "count": 91240, "...": "..." } }, "...": "..." } ],
  "by_key":    [ { "id": "vk_ab12cd34ef56ab78", "name": "ci", "classes": { "input": { "count": 91240, "...": "..." } }, "...": "..." } ],
  "by_key_truncated": false
}
```

- **One bucket, always.** A response is exactly one fixed UTC-day metering bucket (`window` is `[start, end)` epoch seconds). `?window=<bucket-start-epoch>` selects a past bucket (default: the current one); a value that isn't a bucket start, or is in the future, is `400`. Billing periods aggregate client-side from day buckets: raw counts are stored, so the math is exact.
- **The ledger rule:** `spend_micros` (MICRO-units of the cost unit the operator priced the rate cards in, so the math is integer and sub-cent precise; the response's top-level **`currency`** field names its denomination, currently `"USD"`; a JSON integer, **truncated toward zero** from the exact sum of every row the figure covers, so it drops any part of a micro-unit; `classes{}.cost` is the same unit and truncation, taken from that class's own sum; `observations[].spend_micros` is a decimal string with up to three decimals, exact) is derived at read time per member from the dated rate-card history (each request priced at the card in force when it was served) plus the flat per-request fee; a later card does not reprice earlier traffic, and only an attributed backdated amendment changes its declared window. Never store it as a ledger charge; **bill from the raw class counts**. With no `rate_card` configured, the class component derives to 0 and only the flat fee contributes. `currency` is emitted ONLY on this endpoint. The per-key/per-group usage views stay currency-agnostic raw-count ledgers.
- `by_key` is capped at the top 1000 rows by spend; `by_key_truncated` says the cap fired, and `others` (present exactly then) carries the summed remainder, so the counts satisfy `total == sum(by_key) + others` exactly. `spend_micros` is truncated separately for each object, from that object's own exact sum, so the `spend_micros` figures can differ by whole micro-units (the total is never lower than the sum of the parts). `by_member` is never capped. A deleted key's history keeps its `id` (`name` goes `null`).
- `as_of` marks read freshness (counters accumulate live). With no keys minted the aggregations are truthfully empty. Key ids/names only, never a token.

Per-key budget *enforcement* state lives on `GET /keys/{id}/usage`, not here.

From Store record format 2, new budget counts and request fees retain the source UTC day alongside
the serving rate-card identity. A later refund uses the day and wallet its original fee charged.
A one-day rate amendment therefore reprices that day's contributions even in a monthly or lifetime
budget. Older wide budget rows can combine several days under one rate-card identity. Such rows
keep their historical window-based price. The daily report can still price its own retained
metering rows, but it does not identify the historical pool-scoped wallet for every request.

---

## Keys

The virtual-key surface at `/api/v1/admin/keys` (`full` scope for mutations). Key metadata (`KeyView`) carries `{id, name, allowed_pools, group, enabled, created_at, expires_at, labels, state, etag}` plus provenance and lifecycle members (`admin`, `origin`, `minted_by`, `minted_via`, `aud`, `credentials`, `revocation`, `rotation`, `deleted_at`, …) (deny by default: per kind a list names those items, `["*"]` is every item of the kind, `[]` or absent is none, so a key with no `allowed_*` reaches nothing; see the grant rule in [configuration](configuration.md#authrole_bindings-provider-scoped-role-policy)), never the secret or hash. `aud` is the audience a key was minted with: present only on an audience-bound key (omitted, never `null`, on a plain key), fixed at mint and never changed by `PATCH` (which refuses it as an unknown field). A delegated token is not a key and has no view here. Keys are PURE AUTH: every limit lives on the bound group.

**`state`** (additive): `enabled` alone cannot tell a reversible pause apart from either of the two permanent dispositions. `PATCH {enabled:false}`, `POST /keys/{id}/revoke`, and `DELETE /keys/{id}` all leave `enabled: false`, with nothing else on the old wire shape to distinguish them. `state` is one of exactly four values, always derived (never independently settable): `"active"` (enabled, not revoked, not deleted); `"disabled"` (`PATCH {enabled:false}`: reversible, and `PATCH {enabled:true}` restores it); `"revoked"` (`POST /keys/{id}/revoke`: permanent, denylisted, but the row stays live on `GET /keys/{id}`); `"tombstoned"` (`DELETE /keys/{id}`: permanent, denylisted **and** hard-deleted; the row survives only so id-attributed billing/audit history keeps resolving, and it is omitted from a plain `GET /keys` unless you pass `?include=tombstoned`).

| Endpoint | Does |
|---|---|
| `POST /keys` | Mint a key: `201`, body is the metadata plus the **signed token, returned exactly once**. Body: `{name, group?, parent?, allowed_pools?, labels?, expires_in\|expires_at?, issue?, audience?, admin?}` (default expiry 90d). `admin: {scope, verbs?}` makes the key an admin credential (`scope` `read-only` or `full` caps the verbs it holds; absent or empty `verbs` is every verb within `scope`); only a `full` principal may mint one, and an admin key carries no other grant. `audience` binds the token to one protected resource (RFC 8707: an absolute URI, compared for exact equality, never a prefix): a route bound to an audience (the MCP door `<public_url>/mcp`, an A2A door) admits only a key minted for exactly that resource, and a key minted with no `audience` only on routes bound to none, so a key for the tools plane is minted with `"audience": "<public_url>/mcp"`. An empty `audience`, or one beside `issue`, is a `400`. `group` binds the key into the `groups:` limit chain. **Auto-provision**: when `group` names a leaf that does NOT yet exist and `parent` is an existing group, the leaf is created automatically (limits stamped from the nearest-ancestor `child_default`, inherit-only when none) and the key is bound to it. The first self-mint materializes a `user:<sub>` personal budget bucket live in the enforcement chain. If the group already exists, `parent` must match its actual parent (a `409` otherwise, since a mint never re-homes an existing group). `allowed_pools` absent or `[]` = none, `["*"]` = all pools (the intent is stored verbatim; the same for every plane grant `allowed_<root term>`: `allowed_tools`, `allowed_agents`, `allowed_decisions`, `allowed_streams`, the root term never pluralised; any other `allowed_*` spelling is a `400`); `labels` (`{"team": "growth"}`) are echoed onto the key's metric series, never interpreted by enforcement. `issue: [<issued-kind>]` also mints a credential of the issued kind an admitted auth plugin declares (at most one per mint) and returns it once as `issued: [{kind, public_id, secret}]`; a kind no admitted auth plugin declares is a `400`. A fresh mint is always `state: "active"`. Requires **`full`** scope |
| `GET /keys` | List metadata, id-sorted. Strict filters (`?enabled=true\|false`, `?prefix=vk_ab`, `?group=<name>`) where an unparseable value is a `400`, never a silently dropped filter. `?group=` is an exact bound-group match with **no existence check** against the registry: a key can reference a group the running config no longer has, and listing "keys of `g`" must still find them (that dangling state is exactly what an operator hunts). Tombstoned keys are omitted by default; pass `?include=tombstoned` to see them too (their `state` reads `"tombstoned"`). Otherwise "it is gone" and "it never existed" looked the same. An unrecognized `?include=` value is a `400`. Cursor-paginated |
| `GET /keys/{id}` | One key's metadata (including `state`) + its `ETag` header (16 hex chars). Returns the row for a tombstoned id too. `DELETE` never 404s a subsequent single-resource `GET`, only the list omits it by default |
| `PATCH /keys/{id}` | Adjust `enabled` and/or `group`. `{"enabled": true}` on a revoked key is refused `409 conflict` with `BUSBAR-4044`: revoked is permanent. On a self-serve key both changes stick across the user's next sign-in and Refresh ([token exchange](token-exchange.md#admin-actions-and-self-service)). `group` is three-state: absent = unchanged, `null` = unbind (authed + unlimited), value = rebind to an existing group (mint-parity validated). The 1.4.x cap fields are rejected. Honors `If-Match` |
| `DELETE /keys/{id}` | **Tombstone: permanent, irreversible.** Every credential the key has (signed-token binding, SigV4, any future kind) is destroyed; the id is denylisted; `enabled` is forced `false`; a subsequent `GET /keys/{id}` reports `state: "tombstoned"`. The metadata row itself is KEPT (id/name/group/labels only, with no un-delete, no re-enable, and the id never reissued) purely so `GET /keys/{id}/usage` and audit attribution keep resolving by id forever. `204 No Content`; the writing node stops accepting the key immediately. Peers apply the tombstone after their next successful credential refresh. Honors `If-Match`; `404` for an unknown id. **`revoke` is also permanent: there is no reinstatement path for either verb** (see below) |
| `POST /keys/{id}/revoke` | **Non-destructive retirement, but still one-way, and recommended for normal key retirement**: every credential is revoked and the id is denylisted, same as `DELETE`, but `enabled` is the only durable flag touched, and there is no tombstone. `{revoked: id}` on success, `404` for an unknown id; a subsequent `GET /keys/{id}` reports `state: "revoked"`. Because nothing is marked permanently deleted, this is the reach-for-first verb over `DELETE`, and the metadata row (and its usage/audit history) survives. But there is **no un-revoke API**: the denylist has no removal method on any backend, and a revoked subject id stays denylisted forever regardless of `PATCH {enabled:true}` or a fresh credential mint. `verify_token`/SigV4 admission both gate on the denylist before anything else. The real difference from `DELETE` is history retention (metadata row kept vs. tombstoned), **not** reversibility A revocation lives in the Store: restoring the Store from a backup taken before it makes the key active again; see [restoring from a backup](operations.md#restoring-from-a-backup-what-it-undoes-and-what-to-do-next). |
| `POST /keys/{id}/rotate` | Re-issue the key's **credential in place**: `200`, same id (budgets, rate windows, usage history, audit attribution carry over), the writing node rejects the previous credential immediately and returns the new one exactly once. Peers reject the previous credential after their next successful credential refresh. A peer that cannot refresh keeps using its last confirmed cache. Answers the key's metadata (including `state`) plus `token` and `expires_at` (rotation always re-issues a signed token). Rotate does not itself change `enabled`/revoked/tombstoned status, so `state` reflects whatever the key's disposition already was (`active` or `disabled`, or `revoked`, since rotating a revoked key is legal and leaves it revoked); a tombstoned key refuses to rotate at all (`404`). An attached SigV4 credential is untouched. Bearer rotation and SigV4 rotation are independent planes |
| `GET /keys/{id}/usage` | The **attribution view**: `{id, budget_period: "total", window_start: 0, as_of, group, spend_cents, tokens, requests, rate_headroom}`, the key's all-time attribution counters (its limits, if any, live on the bound group's own windows). `spend_cents` (minor units: hundredths of the card's cost unit) is DERIVED at read time from the key bucket's ledger, each request priced at the card in force when it was served, plus fee x requests (nothing dollar-shaped is stored). `rate_headroom`: the fraction `[0,1]` of the tightest `requests`/`tokens` limit across the group chain left in each limit's own window (`null` = no such limit), back off *before* tripping a 429 |

**Rotation is not renewal.** Rotation preserves the key's stored `expires_at`. The returned `expires_at` and the new token's signed expiry are the earlier of that hard deadline (when present) and the current mint-policy deadline. A shorter policy deadline can therefore expire the token before the key row; rotation never extends the key's lifetime or restores an expired key. The request body does not set a new lifetime. To continue beyond the key's expiry, mint a replacement key, update the consumer's credential, and revoke the old key.

**`Idempotency-Key` scope.** A router layer honours `Idempotency-Key` on every non-read admin request: the claim is made in the Store before the handler runs and the answer is replayed byte for byte. On that path the key is 1 to 128 characters of `A-Z a-z 0-9 . _ : -`; anything else is `400 invalid_request`, and a node without a reachable Store answers `503 unavailable` rather than running the request unprotected. Five verbs run their own idempotency instead and skip the layer: `POST /keys`, `POST /keys/{id}/rotate`, `POST /adjust`, `POST /plane-record-write` and `POST /commit-upgrade`. They apply their own key validation and retention (for `POST /adjust`, 1 to 128 ASCII graphic bytes with no automatic expiry, as described above).

**Key mint and rotate.** `POST /keys` and `POST /keys/{id}/rotate` accept `Idempotency-Key`. Authenticated actor, operation, target and SHA256 of the exact request bytes bind a replay; the process retains a response that carries a secret for about 10 minutes (and only while it runs); whitespace changes are changed bytes. A changed request returns `409 idempotency_mismatch` with `effect:not_applied` and no cached secret. In-flight reservations refuse another effect. Secret-bearing responses can replay only while the current process retains their secret; durable applied receipts survive restart without storing the secret and refuse secret replay. Retention is finite: never reuse a completed action key as a new action or blindly retry after its replay window. The replay window ages out settled outcomes only: a mint or rotate whose outcome never settled (the process stopped, the Store lost the reply, or an internal error after the key write) keeps its claim in the Store with no expiry, so every retry with that key, on any node and at any later time, answers `409 conflict` (`idempotency_in_flight`) and never mints or rotates a second time. Reconcile such a key by reading `GET /keys` and send a new `Idempotency-Key` for a new action. A header that is present but malformed (empty, not ASCII, or not 1 to 128 characters of `A-Z a-z 0-9 . _ : -`) is refused with `400 invalid_request` (`malformed_idempotency_key`) before anything is done; it is never ignored.

A key rotate/PATCH/delete that committed but cannot refresh its cache returns `409 mutation_applied` with `effect:applied`, `operation`, non-secret `resource:key:<id>`, `recovery` and `credential_recoverable:false`. Rotation's recovery is `rotate_with_new_action`; other writes use `reread_resource`. This response is evidence of the committed effect, not rejection. A lost secret is never disclosed by parsing a backend message.

If a mint's key write commits but cache reconciliation fails, `POST /keys` returns `409 conflict` with `MINT APPLIED (new secret not returned)` and the committed public key ID. It returns no token or issued secret. The applied outcome is audited and retained for its `Idempotency-Key`; retrying that key does not mint again, including after the response cache is lost. Recover the Store/cache service, then revoke or delete the identified key before minting a replacement. A Store write failure without a confirmed commit keeps the existing uncertain-outcome handling; it is not reported as applied.


**Anti-sprawl caps.** Two optional knobs, both `0` = unlimited by default (an absent knob changes nothing):

- `limits.max_keys_per_principal` caps how many keys may be bound to **one group** (a group = one principal in the self-service model; a user leaf can only hold so many keys). It counts **live** keys only (revoking or disabling a key returns its slot) and it applies to the unbound (`no group`) bucket too. Enforced on **both** `POST /keys` and a `PATCH /keys/{id}` rebind, so a principal cannot be walked past its ceiling one rebind at a time. Over cap ⇒ terminal `409 conflict`.
- `limits.max_auto_provisioned_groups` caps how many groups a mint may **auto-provision** (`parent:`), bounding the *shape* of the limit tree rather than its contents. Every leaf is a new enforcement bucket, version-log entry and overlay row. Over ceiling ⇒ terminal `409 conflict`; mints that bind to an existing group are unaffected.

Minting a key requires `full` scope. A mint should always name a `group` (an unbound key carries no limits at all); issuing an unbound key is a `full`-only action too.

With no store/keys, one unambiguous rule: `GET /keys` answers `200` with an empty page (the keyspace is truthfully empty), single-resource reads answer `404 not_found` (also truthful), and writes answer with an actionable message.

---

## Groups

The `groups:` limit tree, where every limit lives (keys are pure auth), is fully readable and mutable at runtime under `/api/v1/admin/groups`. Reads are `read-only` scope; every mutation is `full`. The read shape (`GroupView`) is `{name, parent?, enabled, limits, child_default?}`; each limit is projected **explicitly** as `{metric, amount, per?, member_set?, on_exhaust?, downgrade_to?}` (`metric` ∈ `requests`|`tokens`|`budget`|`concurrent`; `per` absent only for `concurrent`; `member_set` present only on a set-scoped limit, naming the set; the 1.5.5 read named it `pool`). The config file's compact `{ budget: 3000, per: month }` form is write-side sugar, a consumer never has to know the metric is the map key. The **write** verbs accept a `GroupCfg` verbatim: paste a `groups:` block from config.yaml.

### Reading the tree

| Endpoint | Returns |
|---|---|
| `GET /groups` | Every group, name-sorted. Carries the config-plane `ETag`, so a client reads then mutates without a second round-trip. Cursor-paginated (see Pagination above) |
| `GET /groups/{name}` | One group definition (+ config-plane `ETag`); `404` for an unknown name |
| `GET /groups/{name}/usage` | The group's **derived** current-window usage, one row per enforcement bucket (each `(window, member_set?)` its limits materialise; the 1.5.5 read named the set `pool`): `{group, enabled, buckets: [{window, member_set?, requests, units: [{unit, count}], spend_cents, requests_cap?, unit_caps: [{unit, cap}], budget_cap?, budget_remaining_cents?}], as_of}`. `units` holds the bucket's count of each sum a plane declares (by the name the plane declares), `unit_caps` each count cap the bucket enforces by its unit's name (empty when it caps none). Spend is derived at read time from the ledger, each request priced at the card in force when it was served (nothing dollar-shaped is stored); `spend_cents`, `budget_cap` and `budget_remaining_cents` are minor units. `buckets` is empty for a group with only a `concurrent` limit (or none): there is no windowed ledger to read. The self-service dashboard read: a `user:<sub>` leaf's usage is one person's view |
| `GET /keys?group=<name>` | The keys bound to a group (see the keys table above): a leaf group's keys are one person's keys; a team group's are the team's |

### Mutating the tree

| Endpoint | Does |
|---|---|
| `POST /groups` | Create (or replace) a group at runtime. Body `{ "name": "...", "config": { "parent": ..., "enabled": ..., "limits": [...], "child_default": ... } }`, a config.yaml group block verbatim. **`201` when the name is new; `200` when it replaces an existing overlay group** (honest upsert; re-creating a deleted name clears its tombstone) |
| `PUT /groups/{name}` | Replace an existing **overlay** group, live. `404` for an unknown name (PUT replaces; POST creates) |
| `PATCH /groups/{name}` | **Partial** update: omitted and null legacy fields preserve current values. Non-null values replace the field. This is the ergonomic "raise Alice's budget" (send just `limits`) and "freeze this team" (send `enabled: false`) verb. `limits`/`child_default` replace their whole list when present (a list can't be field-merged); to *clear* `parent` or `child_default`, send `{"clear":["parent","child_default"]}` (either name may be selected). Setting a non-null value and clearing the same field is `400`. An empty child template remains present and stops ancestor-template lookup; it is distinct from clearing. A typo'd field is a `400`, never a silent no-op |
| `DELETE /groups/{name}` | Remove an overlay group, live. **`204`** (still carrying the new config ETag); `404` if unknown; terminal `409` if another group still names it as `parent` (re-parent or remove the children first, because a delete never silently orphans them). The name is tombstoned in the overlay so the deletion survives restart |

**Validate-at-the-door.** Every write runs the mutated registry through the *same* `validate_groups` boot uses (parent exists, chain acyclic, pool qualifiers resolve, limit values sane): a bad group (dangling or cyclic parent, a `pool:` naming no pool) is a `400` that changes nothing. On success the enforcement projection is rebuilt atomically and the new limits are live for the next request; the usage **ledger survives the swap**, so past accrual is preserved across a limit change. A group write (and a key mint that auto-provisions its group) is published as a complete new generation built over the current disk documents and Store overlay, exactly as `POST /config/reload` builds one: the rest of the running configuration returns to disk truth, so a `POST /config/apply` body never written to `config.yaml` is not carried across a group write. A write that cannot be built is refused with its coded error and changes nothing.

**Base groups are file-owned.** A group defined in config.yaml answers every mutation with a terminal `409 conflict`: the API cannot silently shadow operator file config (mirrors hooks). Edit config.yaml and reload instead.

All group mutations honor `If-Match` against the config-plane ETag, are audited (including rejections), recorded in version history, and persisted through the configured Store. A durable Store preserves them across restart; a memory Store is ephemeral. `config.overlay` is no longer a current configuration field, and serving does not read `BUSBAR_CONFIG_OVERLAY`.

```bash
# Raise one group's limits without touching the rest of its definition
curl -s -X PATCH -H "Authorization: Bearer $TOK" -H 'content-type: application/json' \
  --data '{"limits":[{"budget":500000,"per":"month"}]}' \
  http://localhost:8081/api/v1/admin/groups/growth

# How is the team tracking against its caps?
curl -s -H "Authorization: Bearer $TOK" http://localhost:8081/api/v1/admin/groups/growth/usage
```

---

## Changing config over the API

Busbar's config plane is live: an authenticated write takes effect immediately, with no restart and without disturbing in-flight requests. Under the hood an apply atomically swaps the running config snapshot: new requests see the new config; requests already in flight finish on the old one; and surviving lanes keep their learned health (breakers, latency) **by identity**. Config-plane mutations are serialized internally, so concurrent writes can never silently lose one.

**Persistence follows the configured Store.** API-applied hooks, groups and root settings are
persisted through the base `store:` and recovered before serving. A durable Store preserves them
across restart; the memory Store is ephemeral. Busbar leaves the source `config.yaml` unchanged.
The current management grammar is:

```yaml
config:
  locked: false                 # mutable; true selects immutable/GitOps management
```

`config.locked: true` refuses config-mutating admin calls; edit the source configuration and reload
instead. Mutable management requires the Store's atomic conditional-record capability. A mutation
must persist before its new generation is published; a failed persistence operation refuses it.
A read-only config directory does not prevent Store persistence.

An unavailable, incomplete, corrupt or newer Store overlay refuses recovery. Boot with
`--config-only` to skip it and run on the base configuration alone, leaving the overlay records in the Store untouched (`GET /info` then carries the warning `overlay_ignored`; a later reload or apply re-merges the overlay).
`config.overlay` file and boolean selectors are refused by current parsing, and serving never reads `BUSBAR_CONFIG_OVERLAY`. Upgrading an existing config: see [the upgrade guide](migration-1.6.md#the-old-overlay-moves-into-the-store).

### The config plane

| Endpoint | Does |
|---|---|
| `POST /config/validate` | **Dry-run** a proposed config (body `{ "config": {...}, "providers": {...} }`, the `config.yaml` deploy block + `providers.yaml` defs) through the same resolve + validate Busbar runs at boot, applying nothing. A well-formed request is always `200` with the `{ "ok": bool, "errors": [...] }` verdict (an invalid *config* is `ok: false`, not an HTTP error); only a malformed *body* is `400`. Read-only scope: CI can lint |
| `POST /config/apply` | Apply a full config from the request body (validate's exact shape), atomically: invalid = `400`, nothing changes. Returns `{applied, config_version, note, reload_to_apply}` + the new ETag. Live until the next reload/restart returns to disk truth; persist by updating config.yaml. A locked config (`config.locked: true`) refuses with `400` (no runtime config mutation on an immutable/GitOps deployment) |
| `POST /config/reload` | **Re-read config.yaml + providers.yaml from disk and apply atomically**, the boot pipeline at runtime, under normal admin auth (no second credential path). Returns `{reloaded, config_version}`. Invalid disk config is `400` and changes nothing; a Busbar started without config files is `400`. The GitOps primitive: push config, call reload, no restart, no health amnesia |
| `POST /config/rollback` | Restore a retained version's hook surface. Body `{ "version": N }`; guard with `If-Match`. The target is **re-validated against current reality** before the swap (`400` if it no longer resolves); the result is a **new** version; history is append-only. Returns `{restored_version, config_version}`. `404` for a pruned/unknown target. The restored hook surface is built over the current disk documents and Store overlay exactly as `POST /config/reload` builds them (a complete new generation, every check an apply runs), so the rest of the running configuration returns to disk truth: a `POST /config/apply` body that was never written to `config.yaml` is not carried across a rollback. The restored hooks are persisted to the overlay. Applied and refused attempts are both audited (`config.rollback`, resource `config:v<N>`) |
| <a id="post-apiv1adminrestart"></a>`POST /restart` | **Apply the restart-scoped settings by restarting the process**, so an operator never needs a shell (see the `PUT /config/settings` row above for what is restart-scoped). Body is OPTIONAL (`{}` and absent are the same, and `confirm` defaults `false`): `{ "confirm": bool? }`. Drains through the SAME path a signal takes (final budget flush and tracing shutdown happen as they do on `SIGTERM`), so durable audit history is never rewound (the `seq`/`durable_high` counters only advance via `fetch_max`, and this is a process boundary, the only thing that resets them). Responds `202 {restarting, note}` **BEFORE the drain begins**; the drain then closes the connection carrying that response, so a caller who saw no response cannot tell a restart from a crash. Always read the body first. Refuses (`409 conflict`) rather than exit-and-hope: `NoSupervisor` when no process manager is detected and `confirm` was not set (an unsupervised exit would leave Busbar down); `NotRestartable` when this process cannot restart itself. Requires **`full`** scope |
| `PUT /admin-auth` | **Replace the admin auth chain at runtime.** Body `{ "admin_auth": ["<auth-module>", ...] }`; unknown module names are `400` (a typo can never silently drop auth). Guarded against self-lockout: the calling request's own credentials are re-evaluated against the *new* chain, and unless they would still hold `full` scope the change is a terminal `409` that changes nothing. Response is the resource (`{configured, modules, applied, config_version, note}`). **Durable:** the chain is stored in the config overlay's `root` section and wins over `config.yaml`'s `auth.admin_auth` on every later configuration change (a group write, a mint that auto-provisions its group, a settings or named-definition write), on `POST /config/reload` and on restart, so no later change can silently restore a chain you replaced. `DELETE /overlay/root` returns to `config.yaml`'s chain. If the chain changes, the reset checks the caller's credentials against the restored chain and refuses with `409` if the caller would lose full authority. `PUT /config/settings` refuses an `admin_auth` field: this route is its only writer. A locked config (`config.locked: true`) refuses with `400` (no runtime config mutation on an immutable/GitOps deployment) |
| `POST /auth/cache/flush` | **Instant revocation of the credential cache's allow window.** Body `{ "module": "name" }` flushes one identity provider's partition; an empty body flushes everything. Returns `{flushed}` (entries dropped). The deny path never needs this; rejections are never cached |
| `DELETE /overlay/{section}` | **Revert one overlay section to base `config.yaml` truth** (`section` ∈ `groups` \| `hooks` \| `root` \| `plugin_versions` \| `identity-providers` \| `export`, plus the config section of each running plane that declares a named-definition map). Discards ALL overlay mutations for that section: a `groups` reset restores the base limit tree, a `hooks` reset restores base hooks, a **`root` reset discards every durable `PUT /config/settings` override** (security, limits, listen, tls, store, and everything else that block covers) and the admin chain `PUT /admin-auth` stored, a `plugin_versions` reset discards every first-party-plugin rollback pin, and a **named-definition map reset (`identity-providers`, `export`, or a plane-declared map) discards every definition that map was given through the API**. For a plane-declared map, that is every definition registered (and approved) through the API, reverting the plane to whatever `config.yaml`'s own block for that section declares. A build whose planes declare no named-definition map resets only the six sections listed. The other sections' runtime mutations are left untouched. `full` scope, `If-Match` optimistic concurrency, audited, versioned, and the cleared overlay is persisted (the revert survives restart). A section with no overlay state is an idempotent no-op (`changed: false`, ETag/version unchanged). Only a section OUTSIDE the set above is `400`. `root`, `plugin_versions` and the named maps are real, consequential targets, not safe no-ops. A named-map reset that would leave `config.yaml` naming a definition it removes is refused `409` `conflict` naming the entry and its referents; nothing is cleared. An ephemeral Busbar with no config files has nothing to revert to and returns `400` |

### Hooks lifecycle

| Endpoint | Does |
|---|---|
| `POST /hooks` | Register a hook at runtime. Body `{ "name": "...", "config": { "kind": "gate\|tap", "module": "<kind: hook plugin name/alias>", "settings": {...}, ... } }`. `module` names a loaded `kind: hook` module (a hook that forwards to a sidecar is a `kind: hook` module like any other, and `plugins.enabled: true` is required to load one). **`201` when the name is new; `200` when it replaces an existing overlay hook** (honest upsert). A `global: true` hook is live for the next request. Invalid definitions are `400` and change nothing; a base-config-defined name is a terminal `409` (the API never silently shadows file config) |
| `PUT /hooks/{name}` | Replace an existing **overlay** hook, live. `404` for an unknown name (PUT replaces; POST creates); terminal `409` for a base-defined hook or a grant change: `kind`/`prompt`/`user` are immutable (delete and re-register to change them) |
| `DELETE /hooks/{name}` | Remove an overlay hook, live. **`204`** (still carrying the new config ETag); `404` if unregistered; terminal `409` for a base-defined hook. The deletion is tombstoned in the overlay so it survives restart |
| `PUT /hooks/{name}/attachments/{target}` | Attach or reposition an overlay hook in one firing-order list. Body `{"position":"last"}` or `{"position":0}` (zero-based). `target` is `pools`, `pools.<pool>`, a plane section, or `<section>.<instance>`, as listed by the hook's `attachments`. Returns the updated hook; an unchanged attachment does not advance the generation. Base-defined hooks are refused with `409 base_defined`. Full scope, config-class budget |
| `DELETE /hooks/{name}/attachments/{target}` | Detach an overlay hook from one target list and return the updated hook. An absent attachment returns `404`; base-defined hooks are refused with `409 base_defined`. Full scope, config-class budget |
| `PATCH /hooks/{name}/settings` | Choose exactly one body mode: `{"settings":{...}}` replaces the entire bag, dropping omitted keys; `{"edit":{"set":{...},"remove":[...]}}` preserves all unmentioned fields, including hidden secrets. set/remove overlap is `400`; null values are authored values, never removal. Never copy redacted readback into a replacement. Like every hook write, the change builds a new configuration generation that reopens every hook it leaves with its settings, persists the overlay and only then publishes (audited, versioned): the next call runs on the reopened hook. The hook's own refused, failed or timed-out open commits nothing and answers `400` `hook_no_ack` with the hook's words in `details.text`; any other refusal of the candidate answers `400` `config_candidate_refused` (`details: {cause, detail}`, `cause` `instance_open_failed` naming the instance, or `candidate_invalid`); the running generation keeps serving the old settings. If another mutation landed meanwhile, the change is refused with `409`, retry |

All hook mutations honor `If-Match` against the config-plane ETag, are audited (including rejections: probing which names exist leaves a trail), recorded in version history, and overlay-persisted.

```bash
# Register a global compression gate, live immediately (a forwarding `kind: hook` module;
# `<hook-module>` is a placeholder for its name; requires plugins.enabled: true)
curl -s -X POST -H "Authorization: Bearer $TOK" -H 'content-type: application/json' \
  --data '{"name":"compress","config":{"kind":"gate","module":"<hook-module>","settings":{"url":"https://127.0.0.1:8900/"},"prompt":"rw","global":true}}' \
  http://localhost:8081/api/v1/admin/hooks

# Read desired settings metadata and recorded metrics
curl -s -H "Authorization: Bearer $TOK" http://localhost:8081/api/v1/admin/hooks/compress/status

# Remove it
curl -s -X DELETE -H "Authorization: Bearer $TOK" http://localhost:8081/api/v1/admin/hooks/compress
```

### Named-definition maps: one per plane root term

Each plane-owned named-definition map (`name -> {url, ...}`, served under the root term the plane declares; `GET /kinds` lists the registered terms) has the same five operations under its
own root. They are served only on a node whose config carries that section. There is no `/identity-providers` or `/export` map: read their
instances at `/kinds/auth/instances` and `/kinds/export/instances`, and write their sections
through `PUT /config/settings` and `POST /config/apply`.

| Endpoint | Does |
|---|---|
| `GET /<map>` | Every definition in the map. Secrets are never projected (`read-only`) |
| `GET /<map>/{name}` | One definition; `404` for an unknown name (`read-only`). Core identity-provider/export definitions additionally expose `configuration` with schema-public settings values, bound to the same installed generation as the ETag. `configured` and `restart_pending` describe configuration, not a runtime refresh acknowledgement. Plane-owned summaries retain their own disclosure contract |
| `PUT /<map>/{name}` | Create or replace one definition (upsert), persisted to the overlay and live after an atomic rebuild-and-swap. A base-config-defined entry is `409` (edit config.yaml). On `identity-providers`, raising `max_admin_scope` is refused outright. Honors `If-Match` |
| `PATCH /<map>/{name}/settings` | Supply exactly one mode: `{settings:{...}}` retains whole-bag replacement; `{edit:{set:{...},remove:[...]}}` replaces only named top-level setting values and explicitly removes named keys. Omitted settings, including hidden credentials, survive edit mode. Null remains a value; set/remove overlap is refused. Every other definition field is unchanged. The existing base-file and trust-ceiling restrictions remain. Honors `If-Match` |
| `DELETE /<map>/{name}` | Remove one definition; refused `409` while another config section still references it by bare name. Honors `If-Match` |

All of these mutations take the config-class rate budget (see above). The plane trust verbs
(`POST /tools/{name}/connect`, `GET /tools/{name}/changes`, `GET /tools/{name}/health`,
`POST /agents/{name}/connect`, and core's `POST /{term}/{name}/approve`) are described in the
[Hooks & plugins](#hooks--plugins) table.

## Dynamic plugins: install, list, remove, reload

The admin API can push a signed plugin tarball into `plugins.dir` remotely, the same artifact you
would otherwise copy by hand (see [plugins.md](plugins.md)). Full scope, audited, and it CANNOT
bypass the trust model:

- The upload goes through the SAME gates as a boot-time load: in-memory structural validation
  (tarball shape, manifest completeness, `sha256` binding, `abi_version`), the SAME trust
  evaluation (embedded first-party key / `plugins.trust.publishers` and their scoped keys / the
  explicit `allow_untrusted` opt-in for unverified code / anti-downgrade floors), and a name/alias
  conflict check against the already-installed loadable set. An untrusted upload is a
  `409 conflict` naming the exact reason and flag; a malformed one is a `400`; nothing is written in
  either case.
- The endpoint is MANIFEST-ONLY: the uploaded code is never executed during install or listing.
  Loading only ever happens through the boot pipeline (restart / config apply), which re-runs the
  identical three-phase validation. Pushing over the API therefore grants nothing that dropping a
  file in the directory would not; both are inert until the trust gates pass at load.
- Admin-scoped and audited: every attempt (accept AND reject) lands in the hash-chained audit log
  as `plugin.install` / `plugin.remove` with the acting principal.

| Endpoint | Effect |
|---|---|
| `POST /plugins` | Install a signed plugin tarball. Body: `{"file": "<name>.tar.gz", "tarball_b64": "<base64 tarball>"}` (`file` is storage-only; identity comes from the signed manifest inside). `201 Created` with `{file, name, interface_version, trust, version, publisher, note}` |
| `DELETE /plugins/{file}` | Remove a tarball from `plugins.dir` (`204`; `404` if absent). A currently-loaded store keeps running on its loaded handle; removal affects the NEXT load (folder = source of truth) |
| `POST /plugins/reload` | **Live hot swap** (no restart): re-runs the fail-closed plugin pipeline from disk+overlay, rebuilds the registry and `kind: hook` transports, and old libraries drain then unmap. Fail-closed: a bad artifact leaves old plugins serving. Full scope, audited |
| `POST /plugins/rollback` | Explicit, audited, If-Match-guarded rollback. Body: `{"file": "<tarball-filename>"}`. Pins a prior version and lowers the anti-downgrade floor **only for this operator action**. Automatic silent downgrade stays refused. Persists the version pin to the overlay. Full scope, audited |
| `GET /plugins/{file}/schema` | Schema for a module resolved by name or alias in the current registry, or for a configured hook name. Response: `{name, schema, schema_error, trust, source, kind, restart_required_default}`. Supports every plugin kind. The loaded Statement schema takes precedence over the legacy manifest field; absence is `schema:null, schema_error:null`, while malformed legacy schema text is reported separately. Invalid Statement UTF-8/JSON is refused during admission/loading. `source` is `statement` for a linked row, `manifest` for a dropped row (including its Statement projection), using the current module registry entry when the name identifies a configured hook. `trust` is a `PluginTrustView` object with a verdict and signature verification metadata. Artifact catalog URLs use `?source=installed_archive&expected_archive_sha256=<digest>` with the encoded archive filename. This authenticated read inspects the exact current archive bytes under a shared scan gate, without loading code or falling back to an older loaded schema; it works before reload. The response adds `file`, `archive_sha256`, and `schema_state` (`present`, `absent`, or `invalid` legacy schema), with `source: installed_archive`. Changed or missing guarded bytes return 409; malformed requests/archive metadata return 400. Omit `source` for a current-registry lookup, including linked entries. The `source=linked_statement` selector returns 404. Follow the catalog's relative `schema_url`; use `POST /plugins/inspect` for candidates before installation. Module settings schemas describe lifecycle inputs after host secret resolution; they do not replace the separate user SecretRef checks or the surrounding deployment schema |

Catalog rows with a published schema carry a server-resolved relative `schema_url` under the admin origin. Artifact URLs identify the exact complete archive digest. An unreadable/oversized backing archive omits the URL and reports `schema_error`, instead of suggesting a loaded schema describes those unknown bytes. Linked rows can publish it too. When no Statement or legacy schema exists, the URL is omitted. A malformed legacy schema keeps a URL and reports `schema_error`; clients must display that error rather than infer an empty settings object. Module schema publication does not claim activation or expose hidden settings values.

```bash
# Install a signed plugin tarball (takes effect on the next plugin (re)load).
# <plugin>-<version>.tar.gz is a placeholder for any signed artifact of any kind.
curl -s -X POST -H "Authorization: Bearer $TOK" -H 'content-type: application/json' \
  -d "{\"file\": \"<plugin>-<version>.tar.gz\",
       \"tarball_b64\": \"$(base64 < <plugin>-<version>.tar.gz | tr -d '\n')\"}" \
  http://localhost:8081/api/v1/admin/plugins
# -> 201 {"file":"<plugin>-<version>.tar.gz","name":"<plugin>",
#         "interface_version":<kind ABI>,"trust":{"verdict":"trusted","signature_present":true,
#         "key_fingerprint":"<fingerprint>","keys_doc_version":null},"version":"<version>","publisher":"<publisher>",
#         "note":"installed durably in the plugins directory; ..."}

# An UNSIGNED tarball against the strict default posture is refused, nothing written
# (the error object is shown trimmed to code and message; see the error contract above):
# -> 409 {"error":{"code":"conflict","message":"plugin rejected by the trust policy: manifest
#         carries no signature; set plugins.trust.allow_untrusted=true only to permit
#         unverified code"}}

# Inspect the store-kind catalog (manifest-only; never executes plugin code)
curl -s -H "Authorization: Bearer $TOK" 'http://localhost:8081/api/v1/admin/plugins?type=store'

# Remove it
curl -s -X DELETE -H "Authorization: Bearer $TOK" \
  http://localhost:8081/api/v1/admin/plugins/<plugin>-<version>.tar.gz
```

## Example

```bash
# What am I running, and which plugins are compiled in?
curl -s -H "Authorization: Bearer $TOK" http://localhost:8081/api/v1/admin/info

# The whole topology with live health, in one call
curl -s -H "Authorization: Bearer $TOK" http://localhost:8081/api/v1/admin/kinds/core/instances/routing/views/pools

# Preview a config change without applying it
curl -s -X POST -H "Authorization: Bearer $TOK" -H 'content-type: application/json' \
  --data @proposed.json http://localhost:8081/api/v1/admin/config/validate

# Guarded apply: read the config ETag, then chain it
ETAG=$(curl -sI -H "Authorization: Bearer $TOK" http://localhost:8081/api/v1/admin/config | grep -i ^etag | cut -d' ' -f2 | tr -d '\r')
curl -s -X POST -H "Authorization: Bearer $TOK" -H "If-Match: $ETAG" -H 'content-type: application/json' \
  --data @proposed.json http://localhost:8081/api/v1/admin/config/apply
```

---

## The freeze

**v1 is frozen, additive-only, from the 1.6.0 release on.** 1.6.0 replaced the 1.5.5 plane-specific members, such as the token fields of `/usage` and `issue_aws_credential`, with kind-generic ones (`classes`, `by_member`, `issue`/`issued`); see [the upgrade guide](migration-1.6.md). From 1.6.0 on, new fields may appear in any view; no field is ever removed or repurposed; no error `code` ever changes meaning; the scope matrix and the mount prefix are pinned by tests. A breaking change would ship as `/admin/v2/` alongside v1, never in place. Build against v1 and it keeps working.

### Additional authored host and plane metadata

The host form extension publishes `Plugins` directly from `PluginsCfg`, including `trust`, publisher public keys, fetch variants, anti-downgrade floors and current plugin-log settings. `first_party_floors` is runtime-only: use digest-fenced plugin rollback and its persisted version pins instead of authoring that field. Fetch URLs/environment resolution, signature admission and log semantics still use native validation; `--validate` performs no network fetch. Edit loader policy through the canonical source-fenced document transaction, then follow the operation's actual activation/restart result.

`IssuerInput` comes from the installed OAuth authorization-server owner's input schema callback. A build with no owner publishes an explicitly unsupported non-null schema. The actual current grammar includes issuer, raw signing SecretRef, key ID, default grants, access and refresh lifetimes, FAPI2 posture, and operator-provisioned public-key clients. This is separate from identity-provider settings. Missing signing_key deliberately uses an ephemeral boot key; issuer/key/grant/crypto constraints and security-sensitive changes require canonical native validation. Use explicit source-fenced keep/set/remove/reset edits, preserving private input; configured presence is not activation proof.

A2A and MCP schema documents may carry `x-busbar-user-configuration.version:1`, context `raw_user_configuration`. Follow its `schema_ref` and `member_schema_refs` against the **same returned schema document**. This profile covers the owning plane's raw `agents`/`agent_push` or `tools`/`mcp` inputs, including raw SecretRefs; the lifecycle schema root remains separate. The profile stays partial for a complete host document: apply the published host context and native validation, not only a plane's standalone parser. Section `pools` is an injected runtime projection, not an authored registration; use the top-level host `Pools` input instead. A2A protocol_version is accepted but ignored, nonempty egress_scopes is refused, and MCP pinned_pubkey is unsupported. These controls must never be advertised as enforced policy.

Bind an authored profile to the returned canonical module name, kind, version and declaration source, plus exact installed archive digest when supplied. A linked lookup uses the registered name with no `source` selector. A digest-fenced installed-archive lookup describes the selected disk bytes. A legacy manifest schema fallback is not proof of Statement origin. Rejected or unavailable module metadata confers no authoring authority. The existing `input_schema_complete:false` continues to describe lifecycle-schema completeness; it is not silently promoted by the authored extension.

The adjustment outcome is in the body only (`effect`, `receipt_durable`); no response header carries it. A claim-before-binding `action_in_flight` error carries `operation_id`, `effect:unknown` and `recovery:reconcile_ledger_recovery`; clients reconcile those fields without parsing its message.
