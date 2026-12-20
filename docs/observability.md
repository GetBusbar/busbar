# Health, metrics, and observability

Busbar exposes separate liveness and readiness probes, per-lane topology, and Prometheus metrics. This page documents each, plus the signals worth alerting on.

Cross-references: [Circuit breaker](/docs/circuit-breaker/) · [In-flight failover](/docs/failover/) · [Configuration](/docs/configuration/#export) · [MCP](https://github.com/GetBusbar/busbar-plane-mcp/blob/main/docs/mcp.md) and [A2A](https://github.com/GetBusbar/busbar-plane-a2a/blob/main/docs/a2a.md) (what each of the other two planes emits).

## /livez and /readyz

Use `GET /livez` for Kubernetes liveness and startup probes, and `GET /readyz` for readiness and load-balancer checks. Both are available without HTTP credentials on the root data and administration listeners; listener TLS/mTLS requirements still apply. GET returns `text/plain; charset=utf-8`; HEAD returns the same status with no body.

`/livez` returns `200 ok` whenever the process dispatches the request, regardless of upstream outages, spent budgets, store pressure or draining.

`/readyz` returns `200 ok` only when the process is not stopping, every configured plane has opened, and at least one lane is usable when lanes exist. Configured governance must admit new work: a native journal is configured, its admission gate is open and its terminal custody backlog is below the cap. A configured native journal must also accept staging, with available store slots and journal custody capacity. Failure returns `503 not ready`. The checks read admission state without acquiring a grant or a half-open breaker probe. They report observed availability, not an instantaneous remote-store reachability guarantee. An engine with neither governance nor a native journal has no durability condition to satisfy.

## /healthz

```
GET /healthz
```

No auth required. Judged from every plane's live routing seats alike (LLM pools, MCP tool servers, A2A agents). Returns `200 OK` (body: `ok`) if any member of any seat is one its breaker does not suppress. Returns `503 Service Unavailable` (body: `no usable lanes`) if every member is suppressed. A deployment where no seat walks a member (an admin-only engine) has nothing to count: it returns `200 OK` while every configured plane is open, and `503` (body: `plane '<key>' configured but not open`) naming the first configured plane that is not.

This compatibility endpoint retains its existing status and explanatory bodies. Use `/livez` and `/readyz` for probes. Never use `/healthz` as a restart-triggering liveness check: downstream failure does not mean the process needs restarting. The check is side-effect-free: it never steals a HalfOpen recovery probe slot.

A `503 no usable lanes` from `/healthz` means every member is tripped/cooling, hard-down, or budget-exhausted. Check `/stats` for details.

## /stats

```
GET /stats
Authorization: Bearer <client-token-or-virtual-key>
```

Requires auth (client token or virtual key). Returns a JSON topology snapshot, scoped to the calling key's `allowed_pools`: a key with a non-empty `allowed_pools` list sees only its permitted pools and the lanes reachable through them.

The response is `{ "pools": {...}, "lanes": [...] }`. `pools` maps each visible pool name to the list of its members' model names; `lanes` is the array of per-lane records below.

Per-lane fields:

| Field | Meaning |
|---|---|
| `model` | Model name (as declared in `models:`). |
| `provider` | Provider name. |
| `max_concurrent` | Lane's concurrency cap. |
| `inflight` | Currently executing requests. |
| `free_slots` | `max_concurrent - inflight`. |
| `available` | Free concurrency permits for a bounded lane, or the string `"unbounded"` when `max_concurrent` is omitted. |
| `at_capacity` | `true` when a bounded lane is at its `max_concurrent` limit and is therefore shedding/spilling rather than queueing. |
| `availability` | Unified availability from the shared `classify` taxonomy: `"available"` when the lane would admit a request, or the reason it can't, one of `"breaker_open"`, `"at_capacity"`, `"dead"`, `"budget_exhausted"`, `"probe_in_flight"`, or `"shedding"`. |
| `recovery_hint_ms` | Honest lower bound (ms) on when an unavailable lane could next serve (`null` when available or the reason has no self-recovery, e.g. dead/budget). For `probe_in_flight` (another request holds the lane's half-open probe) it is `250`, a fixed lost-probe retry floor; for `at_capacity` with no drain estimate it is the 2000ms at-capacity floor. |
| `breaker_state` | `"closed"`, `"half_open"`, or `"open"`. The independent breaker axis (can be `"open"` and `at_capacity: true` at the same time). |
| `ok` | Lifetime successful upstream responses. |
| `err` | Lifetime recorded upstream failures. |
| `client_fault` | Lifetime upstream answers that are not counted against the breaker: 4xx responses attributed to callers, and message sessions (WebSocket) the upstream itself closed with a close code other than 1000 or 1002, whoever caused the close. |
| `usable` | `true` if the lane is Closed or HalfOpen in any cell. |
| `dead` | `true` if permanently dead (restart to clear). An auth or billing hard-down recovers on a probe, so it never sets this. |
| `dead_reason` | A served lane with a reported hard-down shows `"upstream hard-down"` while unusable. Lanes outside the serving breaker use the lane store's reason, which is empty by default. While a member is on its not-trusted hold (its key moved from its pin, its certificate does not name the host, or it chains to no root the destination trusts) and the lane is not hard-down, it shows `untrusted (<trigger>): <the handshake's words>` (the hold's own reason word, `untrusted`); the lane is not `usable` while the hold stands, and it clears when a re-dial after the hold's cooldown verifies. |
| `cooldown_remaining_s` | Worst-case cooldown remaining across all cells (0 if Closed). |
| `streak` | Current consecutive failure streak (worst across cells). |
| `budget` | Remaining `max_requests` lifetime budget (`-1` = unlimited). |

`/stats` is the first tool to reach for when diagnosing a degraded pool. Check `cooldown_remaining_s` (non-zero means a cell is Open and the value shows when it will try to recover), `streak` (growing streak suggests repeated probe failures), `dead` (a permanently dead lane, cleared by a restart) and `dead_reason` (`"upstream hard-down"` for a served lane). Check the operator diagnostics to determine whether to fix the provider credential or fund the account. The next successful probe recovers the lane.

`/stats` also carries `plugins`: one record per plugin instance whose breaker has moved since the instance opened, beside the lanes. A caller holding a key sees an empty list (plugin instances are the deployment's topology); a caller with no key sees every one.

| Field | Meaning |
|---|---|
| `kind`, `instance` | The plugin kind and the configured instance name. |
| `state` | `closed`, `probing` (one call may enter as the recovery probe), `open` (calls are refused until it recovers by itself) or `stopped` (integrity evidence; only a restart or a reload that opens the instance again clears it). |
| `since` | Unix second of the last state change. |
| `cooldown_until` | Unix second the cooldown ends (0 when none is armed). |
| `ok`, `err` | Recoveries and faults the instance's breaker counted (a healthy call records nothing). |
| `last_reason` | Why it last opened or stopped: `fault`, `hung` or `integrity` (empty when it never did). |

## /metrics

```
GET /metrics
Authorization: Bearer <admin-credential>
```

`/metrics` and `/metrics/hooks` take **admin** auth: only the admin listener serves them (1.5.5 served them on the data listener behind a virtual key; see [the upgrade guide](migration-1.6.md#metrics-moves-to-the-admin-listener)). They are an information-disclosure surface (they reveal pool structure, lane names, and failure rates), so they authenticate with the admin credential (the `admin_auth:` chain; read-only scope is enough), never a client token or virtual key. The data listener does not mount either path: a scrape there gets the same 404 as any other unknown path, whatever `export:` names.

`/metrics/hooks` carries the hook-reported families. Core encodes both, except that an export instance which declares an admin-listener scrape route answers the text forms there; the JSON form is always core's. The representation follows `Accept`: Prometheus text exposition by default (also `text/plain`; `text/plain; version=0.0.4`), `application/openmetrics-text` for OpenMetrics, or `application/json` for the same families as JSON. Responses carry `Cache-Control: no-store`.

These routes are governed by the in-process registry, `telemetry.enabled` (default `true`, independent of any `export:` instance), not by an export instance: removing the export instance on a reload leaves core answering them. With `telemetry.enabled: false` they answer `503 unavailable` with reason `telemetry_disabled`; before the recorder is installed they answer `503 unavailable`.

A gauge series that no write has touched for more than 24 hours, counted from the first scrape that saw its current value, is removed at the next scrape and no longer appears in `/metrics`, so an alert on a gauge that stops being written sees the series disappear rather than hold its last value; the next write brings the series back. This applies to core's own gauges only: plugin-reported families in `/metrics` and everything in `/metrics/hooks` are not removed this way.

### A Prometheus export instance

Install and enable the Prometheus export plugin to serve the text forms of `/metrics` and `/metrics/hooks` on the admin listener. The admin chain still authenticates first. This example allows core to keep serving metrics during a staged rollout. Remove `uninstalled` to require the plugin at startup.

```yaml
export:
  metrics:                      # the INSTANCE NAME, yours to choose
    module: prometheus
    settings: {}
    uninstalled: { accept: skip, reason: "Use core metrics until the Prometheus plugin is installed" }
```

At most ONE such instance is allowed, since it owns the one well-known `/metrics` route. The module's settings (including the retention window that bounds how many seconds of observations it buffers, and the cap on per-key gauge series per scrape) are documented by the plugin itself. The behavior to rely on regardless of module: quantile lines cover only the retained window, `_sum` and `_count` are cumulative, memory is bounded by the window rather than by uptime, and when per-key gauge series (e.g. `busbar_key_spend_cents{key="…"}`) exceed the engine cap, only the first keys in store-returned order are emitted and a warning is logged. Selection occurs before usage reads to bound scrape-path database work; it is not a ranking by spend. Aggregate totals are never affected.

Scraping is not required for correctness. A gateway with the instance configured and nothing scraping it retains one window and no more.

## Metrics to watch

**The model plane and the mounted planes have separate request families.** On
the model (LLM) plane `busbar_requests_total` and `busbar_request_duration_seconds` are labelled `ingress_protocol`, `pool`, `outcome` (the counter) and
`ingress_protocol`, `pool` (the histogram), with **no** `plane` label.
The MCP and A2A planes emit a parallel pair, `busbar_plane_requests_total` and
`busbar_plane_request_duration_seconds`, which add a `plane` label holding the plane key (`tools`, `agents`) so tool calls and
agent tasks are compared with `sum by (plane)`. On those planes `pool` currently reads `unresolved`
(the plane's door counts the request before its routing target is resolved).

`ingress_protocol` reads `jsonrpc` on the `tools` (MCP) plane, because JSON-RPC 2.0 is the one wire format
that plane speaks — a transport is not a wire format, and MCP over streamable HTTP and MCP over
stdio are the same message shape. **On the `agents` (A2A) plane it names the binding leg the request
actually arrived on**: `jsonrpc`, `http+json` or `grpc`. That plane declares three wire formats and
labels its own requests from inside the reader, because two of the three are spoken at the same
door and only the reader knows which one spoke, so `sum by (ingress_protocol)
(rate(busbar_plane_requests_total{plane="agents"}[5m]))` compares the three bindings against each other
directly. The one exception is a refusal issued *before* any A2A handler runs — an audience-bound
`401`, a `413`, a `404` — which carries the binding the **door** declares: `jsonrpc` for everything
under the `/a2a` mount (including the HTTP+JSON rows, which live under it), and `grpc` for the
`/lf.a2a.v1.A2AService/*` mount, which is claimed separately precisely so it has an audience and a
label of its own.

A refusal issued before a plane's handler runs is counted too: a `401` on an audience-bound MCP
endpoint appears as `busbar_plane_requests_total{plane="tools",outcome="client_error"}`. That is
deliberate, and it is the signal an operator most often has nothing else to see.

> **Note:** `busbar_requests_total` and `busbar_request_duration_seconds` are model-plane-only and have no `plane` label. Per-plane request counts for MCP and A2A
> live on `busbar_plane_requests_total` / `busbar_plane_request_duration_seconds` families.
> For one query spanning all three planes, sum the model and plane families together; their label
> sets are identical apart from the `plane` label the new families add.

| Metric | Type | Labels | What to watch for |
|---|---|---|---|
| `busbar_requests_total` | counter | `ingress_protocol`, `pool`, `outcome` | Model (LLM) plane only. `outcome=exhausted` rising → pools running out of healthy members. `outcome=error` → 5xx-class problems reaching the client; `outcome=client_error` → 4xx relayed to callers. |
| `busbar_plane_requests_total` | counter | `plane`, `ingress_protocol`, `pool`, `outcome` | Mounted planes (`plane` is `mcp` / `a2a`). Same `outcome` vocabulary as the model counter. |
| `busbar_upstream_attempts_total` | counter | `pool`, `lane` | Real upstream calls, re-counted per failover hop. Ratio to `busbar_requests_total` > 1 indicates failovers are happening. |
| `busbar_upstream_failures_total` | counter | `pool`, `lane`, `disposition` | `disposition` is `transient_upstream`, `attempt_timeout`, `hard_down`, or `context_length`. `hard_down` requires intervention (auth/billing problem). |
| `busbar_breaker_trips_total` | counter | `pool`, `lane` | One per Closed→Open trip (reopens don't count). A spike means a backend just went down. |
| `busbar_upstream_untrusted_total` | counter | `pool`, `lane`, `trigger` | **Alert on any increase.** An upstream dial refused because the far end is not the destination configured: `trigger` is `pin_mismatch` (its key moved from its `tls.pin_spki` or `outbound.tls.destinations` pin), `name_mismatch` (its certificate does not name the host) or `unknown_issuer` (its certificate chains to no root the destination trusts: what a TLS-intercepting proxy with its own CA presents). A possible interception, never an outage: the member is not charged to the breaker and the caller gets `403`. See [Not trusted is not an outage](circuit-breaker.md#not-trusted-is-not-an-outage). |
| `busbar_failovers_total` | counter | `pool`, `reason` | `reason` is `timeout`, `connect`, `transient_upstream`, `attempt_timeout`, `hard_down`, or `context_length`. `untrusted` counts a dial refused as not trusted (above). A high rate on one pool indicates a flapping member. |
| `busbar_translations_total` | counter | `from`, `to` | Cross-protocol translation hops. Useful for auditing unexpected protocol conversion. |
| `busbar_insecure_transport_admitted_total` | counter | `kind`, `instance`, `accept` | Needs (OPEN, STARTTLS, FETCH) admitted under the instance's `insecure_transport.accept` (`plaintext` or `unverified_tls`). It counts admitted Needs, pooled reuse included, not TCP dials. The acceptance itself is audited once at boot (`config.insecure_transport_accepted`). |
| `busbar_egress_private_reach_total` | counter | `instance` | Dials admitted under the instance's `private_reach` lift (a private or loopback address reached at one of its declared origins). A pooled reuse dials nothing and is not counted. The grant itself is audited at every boot and kept reload (`config.private_reach_granted`). |
| `busbar_request_duration_seconds` | histogram | `ingress_protocol`, `pool` | Model (LLM) plane only. End-to-end latency including failover hops. |
| `busbar_plane_request_duration_seconds` | histogram | `plane`, `ingress_protocol`, `pool` | Mounted planes (`plane` is `mcp` / `a2a`). End-to-end latency for tool calls and agent tasks. |
| `busbar_key_spend_cents` | gauge | `key` + mint labels | Per-virtual-key DERIVED spend (abstract minor units, all-time attribution bucket), recomputed at scrape time from the ledger, each request priced at the card in force when it was served, plus the flat fee. |
| `busbar_bucket_spend_cents` | gauge | `bucket`, `group`, `window` | Derived spend per (group, window) enforcement bucket (`bucket` = `group:<name>@<window>`). |
| `busbar_bucket_budget_remaining_cents` | gauge | `bucket`, `group`, `window` | Budget cap minus derived spend, only for buckets with a `budget` limit. Use for burn-rate alerting: point Alertmanager at 80% burn, since Busbar ships the hard 100% stop only and alerts live outside the core. |
| `busbar_key_units_total` | gauge | `key`, `unit` + mint labels | Accumulated count of each unit a virtual key consumed (all-time attribution bucket), one series per unit of the one list (a class a plane ledgers, or a sum a plane declares) the key holds a count of. |
| `busbar_bucket_units` | gauge | `bucket`, `model`, `unit` (+ mint labels on key buckets) | Per-(bucket, model, unit) counts for the bucket's current budget window, from the ledger. `bucket` is a virtual-key id or `group:<name>`; `unit` is each unit of the one list (a class the lane's plane ledgers, or a sum a plane declares) the lane holds a count of, named as its plane declares it. The raw material for any external per-model cost dashboard (multiply by your own catalog). |
| `busbar_lane_state` | gauge | `pool`, `lane` | Circuit-breaker health of THIS pool's own breaker cell for the lane, never folded with another pool that shares the lane: `0` = Closed (healthy), or Open with its cooldown elapsed so the next request is the recovery probe; `1` = HalfOpen, a recovery probe is in flight on this pool's cell right now; `2` = tripped, this pool's cell is Open or cooling down (or the lane is hard-down). Emitted for every plane: MCP and A2A destinations report under their plane-qualified target or pool key as `pool` (for example `tool:<server>`, `agent:<pool>`) with the member position as `lane` (`0` for a single registered target), once a request has been sent to them. Side-effect-free at scrape time. |
| `busbar_lane_available` | gauge | `pool`, `lane` | Unified availability from the shared `classify` taxonomy (the same one routing dispatches on): `1` = the lane would admit a request right now, `0` = unavailable for ANY reason (breaker Open, at-capacity, dead, budget, probe-in-flight). Pair with `busbar_lane_state` (breaker) and `busbar_lane_available_permits` (capacity) to see which axis is the cause. Replaces the former `busbar_lane_at_capacity`. Side-effect-free. |
| `busbar_lane_recovery_hint_ms` | gauge | `pool`, `lane` | Honest lower bound (ms) on when an unavailable lane could next serve, from the same `recovery_hint_ms` that feeds `Retry-After`: breaker `until` for an Open lane, the at-capacity floor (2000ms) for a saturated one. `0` when available or the reason has no self-recovery (dead/budget). Side-effect-free. |
| `busbar_lane_available_permits` | gauge | `pool`, `lane` | Free concurrency permits for a bounded lane (`0` = saturated), the independent capacity axis. Unbounded lanes emit no sample. Side-effect-free. |
| `busbar_member_set_queued` | gauge | `pool` | Requests currently parked in the `on_exhausted: queue` bounded wait, per pool. Side-effect-free. |
| `busbar_governed_admissions_live` | gauge | none | Governed admissions alive: each is released only after its unit's terminal checkpoint is staged, so a shutdown drain waits for this to reach `0`. Side-effect-free. |
| `busbar_route_policy_selections_total` | counter | `pool`, `policy` | Requests where a routing policy produced a usable ranked order. Only incremented on a successful `Order` outcome; abstains and on-error fallbacks are not counted. |
| `busbar_route_policy_rejections_total` | counter | `pool`, `policy`, `status` | Requests deliberately rejected by a routing hook's `reject` verb (a 4xx to the caller, no upstream dispatched). A guardrail saying no, not a failure. |
| `busbar_billing_truncated_total` | counter | none | Units whose answer the plane said was truncated before their usage could be read (the plane states it; busbar counts it once per unit). Each is also one `plane-usage-unread` audit row (BUSBAR-5046) ending `unread:truncated`. The unit bills only the usage the plane stated, never an estimate. Same name as 1.5.5, so an existing alert keeps working; it reads `0` from boot. Alert on a non-zero rate: answers are being cut before their usage. |
| `busbar_plane_channel_unattributed_total` | counter | none | Plane channel messages the host dropped because no ask was open and the plane stated no fallback to write them to. |
| `busbar_plane_channel_slot_full_total` | counter | none | Plane channel messages the host dropped because the receiving slot's queue was full. |
| `busbar_plane_forward_walk_refused_total` | counter | none | A plane FORWARD the host refused because it named another walk (member, upstream or any other want) than the one its request was admitted on: the request is refused and nothing is walked. Counted once per refusal; each plane instance logs `forward_walk_refused` once per window with the count it held. Any non-zero value means a plane is misbehaving. |
| `busbar_plane_judge_rate_limited_total` | counter | none | A plane JUDGE lookup the host refused because that plane instance was past its lookup allowance (64 name lookups a second, bursts of 128). The plane is answered `DEST_UNRESOLVABLE` and the resolver is not asked. Counted once per refused lookup; the first also logs BUSBAR-7114. A sustained non-zero rate means a plane is using JUDGE to make the host resolve names. |
| `busbar_line_break_refused_total` | counter | none | Messages the host refused before writing them because a line break inside would make them more than one framed message: a plane's channel message holding a `\n` or `\r` on a newline-delimited channel or a `\r` on an SSE channel (nothing of it is sent, and the plane session that wrote it gets `P_ERROR` on that channel's exchange), or a line of busbar's own standard output holding one (that line is not written). Each also logs a WARN. Any non-zero value means a plane is writing unescaped line breaks. |
| `busbar_listener_cap_refusals_total` | counter | none | Connections a listener (`listen`, `admin_listen`, or a plugin's inbound bind) accepted past its connection cap and closed without a byte. The cap is the bind's `max_conns` when its settings state one, else half of what the process open-files limit (`ulimit -n` / `LimitNOFILE`) leaves at boot, shared by all of a bind's per-core listeners. Each refusal also logs a WARN (at most one per accept backoff window). A non-zero rate means the node is at its connection cap: raise the open-files limit or `max_conns`. |
| `busbar_plugin_inspect_cap_refusals_total` | counter | none | Plugin inspections (`POST /plugins/inspect`, `GET /plugins/{file}/schema`) refused with 503 because this process already opened its cap of 32 distinct images (or 4 GiB of them) for inspection. Each is also an audit row `plugin.inspect` (`refused`, reason `inspect-cap`), and a WARN `plugin.inspect.cap_reached` logs at most once an hour. The cap never evicts; a restart clears it. |
| `busbar_plugin_inspect_slot_held_seconds` | gauge | none | How long the one plugin inspection slot has been held, in seconds (0 when free), as of the last inspection request. Past 10 s the inspected image's initializer or describe has not returned: every uncached inspection answers 503 and a WARN `plugin.inspect.slot_held` logs once a minute until it returns or busbar restarts. |
| `busbar_tap_notifications_dropped_total` | counter | none | A fire-and-forget tap notification dropped because the in-flight cap was reached (slow or unreachable tap endpoint), or because the tap worker is not running (it failed to start at boot, which is logged once). Global backpressure, not per-request. Alert on a non-zero rate. |
| `busbar_datagram_secured_dropped_total` | counter | none | A secured datagram send dropped because its media path's DTLS handshake had not connected and the path already held 64 sends or 64 KiB for it. A peer that keeps a path alive without completing the handshake cannot grow the gateway's memory. |
| `busbar_hook_calls_total` | counter | `hook`, `point` | Calls made to a hook, by the hook name you configured and the call point (`route`, `rewrite` or `notify`). Every attempt counts, so a fallback that runs counts under its own name. |
| `busbar_hook_call_failures_total` | counter | `hook`, `point`, `reason` | Hook calls that produced no answer: `port` (the hook failed, was refused or timed out), `unconfirmed` (the request content could not be confirmed for the hook) or `unprojected` (the host could not build the hook its view). A failure also counts in `busbar_hook_calls_total`. |
| `busbar_hook_call_duration_seconds` | histogram | `hook`, `point` | How long each hook call took, in seconds, from the moment the host began it to its answer or failure. |
| `busbar_hook_project_over_cap_total` | counter | `part` | A plane's `request` answer passed one of the host's projection caps, so the host refused it as a plane fault (the request is answered as any malformed plane answer is, and nothing it projected reaches a hook). An answer carries ONE document: one CONVERSATION or one CONTENT, never both, never twice. `part` is `conversation` (a CONVERSATION that is the answer's second document; a CONVERSATION's size is held only by the request body limit, `request_body_max_bytes`, which bounds the whole answer), `content` (a CONTENT over 4 MiB, or one that is the second document), `fields` (a declared PROJECT_FIELD key stated twice; a plane declares at most 64 keys, each value at most 1,024 bytes) or `facts` (a projection fact id, PJ_MEMBER to PJ_TEXT_COMPLETE, stated twice). Each refused answer counts once. A warning names the plane instance, the record tag and its size (never its bytes), and is rate-limited per instance: the 1st, 2nd, 4th, 8th... refusal writes one line stating the count. A hook's REWRITE is held to the cap of the document it replaces (4 MiB for a CONTENT, the plane's whole-answer limit for a CONVERSATION) and is otherwise treated as a rewrite that does not fit (the rewriting hook's `on_error` decides). Any non-zero value means a plane is misbehaving. |
| `busbar_hook_rewrite_refused_total` | counter | none | A hook granted `prompt: rw` answered a REWRITE that is not one JSON object, or names a top-level key the receiving plane did not declare rewritable (its D_REWRITE_KEY items). The host never hands such a REWRITE to the plane: it is the rewriting hook's failure, so its fallbacks and then its `on_error` decide, and the hook's record says it failed. Each refusal counts once. BUSBAR-6021 names the hook (never the REWRITE), once per hook until one of its REWRITEs is accepted again. A plane that declares no key takes no REWRITE. |
| `busbar_plane_retired_word_refusals_total` | counter | none | Plane answers the host refused because they stated a word the plugin interface retired (a retired record number or value, BUSBAR-7115) or opened work without a valid run lifetime (BUSBAR-7116). Each is a plane fault, refused whole: nothing in the answer takes effect. Each instance's first refusal writes its coded warning, then each power of two of that instance's count. Any non-zero value means a plane is built against an older plugin interface. |
| `busbar_audit_stage_failures_total` | counter | none | Terminal audit originals refused before native confirmation. The request fails or its stream terminates with an error; an upstream side effect may already have occurred. See BUSBAR-2051. |
| `busbar_audit_queue_refusals_total` | counter | `class` | The bounded admin audit queue (256 originals, 64 of them kept for operator rows) refused a row. `class` is `operator` (an admin mutation found no audit place and was refused 503 `audit_unavailable` with `Retry-After` BEFORE it acted: nothing was performed), `unit` (a data-path unit row is held in order outside the bound; past 8 MiB held, new units are refused `GatewayFull` at admission), `engine` (an engine event stays due in its coalescer, its later events counted in `data.coalesced`) or `background` (another host row, held in order). No row is ever dropped. Each refusal also raises the coalesced engine event `audit.backpressure`. Alert on a sustained non-zero rate: the store is not keeping up with audit appends. |
| `busbar_audit_late_rows_served_total` | counter | `view` | Audit rows that arrived behind a reader's cursor after it was handed out (a fork of a `seq` already read, a node's row stamped below the cursor, a chain new to the reader) and were served first on that reader's next page, flagged `late`. `view` is `fleet` or `chain`; no chain, node or hash is a label. Each is an integrity event (split brain, a restored node, or tampering): alert on any increase. The node also logs one WARN per re-read naming the chain. |
| `busbar_webhook_logs_dropped_total` | counter | none | A request-log webhook delivery shed because the bounded delivery pool was saturated (the endpoint is slow or unreachable). Global backpressure. A non-zero rate means logs are being dropped silently. |
| `busbar_file_logs_dropped_total` | counter | none | A request-log FILE append shed because that sink's bounded in-flight append pool was saturated (a slow or stalled filesystem: full disk, hung mount). The file-sink counterpart of the webhook counter above. A non-zero rate means request-log lines are being dropped. |

**Mint labels.** Key labels attached at mint (`labels: {"team": "growth"}`) are echoed verbatim onto that key's gauge series, so Grafana can `sum by (team)` and Alertmanager can fire per team without Busbar knowing what a team is. Label keys are operator-chosen at mint (admin-plane bounded), never request bytes.

**Spend is derived; the hard cap holds fleet-wide.** Every spend gauge above is recomputed on each scrape from ledger quantities and dated rates ([how spend is derived](admin-api.md#keys)), so a rate correction shows on the next scrape. When N Busbar nodes share a durable store, each node scrapes its own in-memory window counters, while the budget hard cap is enforced against credit each node reserved from the shared store, so the fleet never admits past it (see [operations.md](operations.md)).

The `pool` label is always a configured pool name or the sentinel `unresolved` (for routes that did not resolve to a pool). It is never a raw client-supplied model string, which would create unbounded label cardinality.

Deeper observability rides the single `export:` surface: a `kind: export` module for traces and another for per-request logs, each an instance under `export:`. All export destinations are governed by the one destination guard: private-address targets are refused by default (`outbound.block_private_addresses: true`) and a cloud-metadata target is always refused. A registration that must reach a private address opts in per registration with `allow_private`; there is no global allow list (the old `advanced.allow_destinations` is ignored). A module may also permit plaintext `http://` to loopback for a local collector; see the plugin's own documentation. Because `export:` is a NAMED map, several instances of one module are allowed: for example two log-delivery instances, one to your log store and one to a SIEM. See [configuration.md](configuration.md#export).

**The per-request log record.** An instance that takes `logs` receives one record per served request as its answer ends: `correlation_id` (the unit id, the answer's `X-Request-Id`), `ts`, `pool` (the member group the request walked, where it walked one), `outcome`, `latency_ms`, and one `attr.<name>` member per label fact the plane stated: a fact key the plane declares with `FK_LABEL` (`D_FACT_KEY`), under the name it declares (the model plane states `ingress` and `op`). The kernel copies a label as it is and reads no word of it. An instance with an explicit `fields:` list receives only the fields it names, so it takes no label member.

### Metric reference

Every `busbar_` family the host emits, or lets a plane emit on its behalf, with its type, fixed label
keys, unit and help text. The table is generated from the host metric catalogue, and a docs test
fails when it drifts. The key and key-bucket gauges also carry the key's mint labels, which are
operator-chosen and not listed.

<!-- metric-catalogue:begin (generated from busbar_kernel::snapshot::catalogue::HOST_METRICS; regenerate with UPDATE_DIAGNOSTICS=1 and the busbar catalogue_tests) -->
| Metric | Type | Labels | Unit | Help |
|---|---|---|---|---|
| `busbar_admission_denied_total` | counter | `gate` | none | Work refused by a bounded admission gate, by gate |
| `busbar_audit_cursor_refused_total` | counter | `reason` | none | Audit feed cursors refused, by reason: bad_signature (the cursor's tag did not verify: edited, forged, or minted under a signing key this node does not hold) |
| `busbar_audit_late_rows_served_total` | counter | `view` | none | Audit rows that arrived behind a reader's cursor (a fork of a read seq, a row stamped below the cursor, a chain new to the reader) and were served on the reader's next page, by view: fleet or chain |
| `busbar_audit_queue_refusals_total` | counter | `class` | none | Admin audit rows the bounded queue refused, by class: an operator mutation refused before it acted, or a unit, engine or background row its owner holds; never a loss |
| `busbar_audit_stage_failures_total` | counter | none | none | Terminal audit originals refused before native confirmation |
| `busbar_billing_truncated_total` | counter | none | none | Units whose answer the plane said was truncated before their usage could be read (each is also a plane-usage-unread row, unread:truncated); the unit bills only the usage the plane stated, never an estimate |
| `busbar_breaker_trips_total` | counter | `pool`, `lane` | none | Circuit-breaker trips, by pool and lane |
| `busbar_bucket_budget_remaining_cents` | gauge | `bucket`, `group`, `window` | count | Budget-group cap minus derived spend for the current window |
| `busbar_bucket_spend_cents` | gauge | `bucket`, `group`, `window` | count | Derived spend (abstract minor units) per budget-group bucket for its current window, recomputed from the token ledger x the current rate card at scrape time |
| `busbar_bucket_units` | gauge | `bucket`, `model`, `unit` | none | Per-(bucket, model, unit) count of each unit of the one list in the bucket's current budget window (key buckets add the key's mint labels, budget-group buckets add group and window; derived from the ledger at scrape time) |
| `busbar_budget_overshoot_micros_total` | counter | `limit` | none | Micros live sessions and streams ran past an on_exhaustion: finish budget limit, by limit id; each checkpoint adds what it overshoots beyond the last |
| `busbar_build_info` | gauge | `version` | none | Build identity: always 1, labelled with the running version |
| `busbar_caller_credential_refused_total` | counter | `cause` | none | Passthrough attempts refused for the caller's own upstream key, by cause: absent (no key on the carrier its passthrough member reads, refused before dialling) or refused (the key was not accepted by the upstream or the member's outbound auth) |
| `busbar_credential_at_rest_plain_refused_total` | counter | none | none | Recoverable credential rows stored in the clear (v1:plain) that a keyed node refused after its boot re-seal pass completed; never used to authenticate (BUSBAR-8039) |
| `busbar_credential_issues_total` | counter | `outcome`, `reason` | none | Credentials planes asked core to issue (I_ISSUE_FOR_RESOURCE), by outcome (issued, denied, not_trusted) and reason |
| `busbar_egress_private_reach_total` | counter | `instance` | none | Dials admitted under an instance's private_reach lift, by instance; a pooled reuse dials nothing and is not counted |
| `busbar_export_audit_integrity_failures_total` | counter | `instance` | none | Export audit integrity failure occurrences by instance |
| `busbar_export_capture_refusals_total` | counter | `instance`, `reason` | none | Export capture admission refusals by instance and bounded reason |
| `busbar_export_custody_total` | counter | `instance`, `stream`, `level` | none | Accepted export lines by instance, stream and checked custody level |
| `busbar_export_disk_faults_total` | counter | `instance`, `fault` | none | Export disk-lane faults by instance and fault (open, append, retention, shift, rename) |
| `busbar_export_dropped_total` | counter | `instance`, `reason` | none | Terminally discarded export lines by instance and bounded reason |
| `busbar_export_held_lines` | gauge | `instance`, `reason` | none | Current retained export ciphertext lines with an unavailable key by instance |
| `busbar_failovers_total` | counter | `pool`, `reason` | none | Failover events, by pool and reason |
| `busbar_file_logs_dropped_total` | counter | none | none | Request-log file appends shed because the sink's bounded in-flight append cap was saturated |
| `busbar_governed_admissions_live` | gauge | none | count | Governed admissions alive: released only after the unit's terminal checkpoint is staged (scrape-time) |
| `busbar_hook_call_duration_seconds` | histogram | `hook`, `point` | seconds | Hook call duration in seconds, by hook name and call point |
| `busbar_hook_call_failures_total` | counter | `hook`, `point`, `reason` | none | Hook calls that produced no answer, by hook name, call point and reason (unconfirmed, unprojected, port) |
| `busbar_hook_calls_total` | counter | `hook`, `point` | none | Calls made to a hook, by hook name and call point (route, rewrite, notify); every attempt counts, fallbacks included |
| `busbar_hook_project_over_cap_total` | counter | `part` | none | Request answers refused because the plane's projection passed a host cap, by part: conversation (a second document: a CONVERSATION beside another CONVERSATION or a CONTENT; its size is held by the request body limit), content (over 4 MiB, or a second document), fields (a declared key stated twice; at most 64 keys of at most 1,024 bytes), facts (a projection fact id stated twice) |
| `busbar_hook_rewrite_refused_total` | counter | none | none | Hook REWRITEs refused before the plane because they were not one JSON object or named a top-level key the plane did not declare rewritable (BUSBAR-6021); each is the rewriting hook's failure |
| `busbar_insecure_transport_admitted_total` | counter | `kind`, `instance`, `accept` | none | Needs (OPEN, STARTTLS, FETCH) admitted under an instance's insecure_transport acceptance, by kind, instance and accept; pooled reuse included, not TCP dials |
| `busbar_key_spend_cents` | gauge | `key` | count | Per-virtual-key accumulated all-time spend in cents (all-time attribution bucket), plus the key's mint labels (scrape-time) |
| `busbar_key_units_total` | gauge | `key`, `unit` | count | Per-(virtual key, unit) accumulated all-time count of each unit of the one list the key consumed (all-time attribution bucket), plus the key's mint labels (scrape-time) |
| `busbar_lane_available` | gauge | `pool`, `lane` | count | Per-(pool,lane) availability from the shared classify taxonomy: 1 = would admit, 0 = unavailable for any reason (breaker/capacity/dead/budget) (scrape-time) |
| `busbar_lane_available_permits` | gauge | `pool`, `lane` | count | Per-(pool,lane) available concurrency permits for a BOUNDED lane (scrape-time; unbounded lanes emit no sample) |
| `busbar_lane_inflight` | gauge | `pool`, `lane` | count | Per-(pool,lane) in-flight requests (held concurrency permits) (scrape-time) |
| `busbar_lane_recovery_hint_ms` | gauge | `pool`, `lane` | milliseconds | Per-(pool,lane) honest lower bound (ms) on when an unavailable lane could next serve; 0 when available or no self-recovery basis (scrape-time) |
| `busbar_lane_request_duration_seconds` | histogram | `pool`, `target`, `model`, `instance` | seconds | Request duration in seconds by lane, labelled pool, target, model and instance |
| `busbar_lane_state` | gauge | `pool`, `lane` | count | Per-(pool,lane) circuit-breaker health: 0=healthy, 1=half-open, 2=tripped (scrape-time) |
| `busbar_line_break_refused_total` | counter | none | none | Messages refused before they were written because a line break inside would make them more than one framed message |
| `busbar_listener_cap_refusals_total` | counter | none | none | Connections a listener accepted past its connection cap and closed unanswered |
| `busbar_login_attempts_total` | counter | `method`, `outcome` | none | Credential submissions, by login method and outcome |
| `busbar_login_throttled_total` | counter | `method`, `limiter` | none | Throttled credential submissions, by login method and limiter |
| `busbar_member_set_queued` | gauge | `pool` | count | Per-pool requests currently parked in the on_exhausted queue bounded wait (scrape-time) |
| `busbar_metering_pending_coalesced_total` | counter | none | none | Metering cells coalesced into a per-bucket overflow sentinel because the write-behind accumulator was at its cap (sustained store outage); totals preserved, per-key attribution collapsed |
| `busbar_money_results_refused_total` | counter | `site` | none | Money steps at a unit's end that answered an error, so their money was not carried and the step is retried (BUSBAR-8034), by site |
| `busbar_plane_channel_slot_full_total` | counter | none | none | Plane channel messages dropped because the receiving slot's queue was full |
| `busbar_plane_channel_unattributed_total` | counter | none | none | Plane channel messages dropped because no ask was open and there was no fallback to write them to |
| `busbar_plane_forward_walk_refused_total` | counter | none | none | Plane FORWARDs refused because they named another walk than the one their unit was admitted on |
| `busbar_plane_judge_rate_limited_total` | counter | none | none | Plane JUDGE lookups refused because a plane instance was past its lookup rate |
| `busbar_plane_request_duration_seconds` | histogram | `plane`, `ingress_protocol`, `pool` | seconds | End-to-end mounted-plane request duration in seconds, by plane |
| `busbar_plane_requests_total` | counter | `plane`, `ingress_protocol`, `pool`, `outcome` | none | Total mounted-plane requests, by plane, ingress protocol, pool, and outcome |
| `busbar_plane_retired_word_refusals_total` | counter | none | none | Plane answers refused because they stated a word the plugin interface retired (BUSBAR-7115) or opened work without a valid run lifetime (BUSBAR-7116); each is a plane fault and nothing in it takes effect |
| `busbar_plane_watch_refused_total` | counter | `reason` | none | Plane channel holds refused because their member was past its line or resource hold quota, by reason |
| `busbar_plugin_breaker_state` | gauge | `kind`, `instance` | count | Per-(kind,instance) plugin breaker state: 0=closed, 1=probing, 2=open, 3=stopped, 4=closing (scrape-time) |
| `busbar_plugin_breaker_trips_total` | counter | `kind`, `instance` | none | Plugin instance breaker trips (closed to open), by kind and instance (scrape-time) |
| `busbar_plugin_inspect_cap_refusals_total` | counter | none | none | Plugin inspections refused because the process opened its cap of distinct images for inspection |
| `busbar_plugin_inspect_slot_held_seconds` | gauge | none | seconds | How long the one plugin inspection slot has been held, in seconds (0 when free) |
| `busbar_plugin_label_refused_total` | counter | none | none | Plugin-reported metric labels the host refused |
| `busbar_plugin_request_headers_truncated_total` | counter | none | none | Plugin route requests whose forwarded headers were truncated to the plugin cap |
| `busbar_plugin_response_headers_rejected_total` | counter | none | none | Plugin route responses whose headers the host rejected |
| `busbar_rate_card_history_alarms_total` | counter | none | none | Rate-card history alarms raised by the prices runtime |
| `busbar_request_duration_seconds` | histogram | `ingress_protocol`, `pool` | seconds | End-to-end request duration in seconds |
| `busbar_request_phase_client_errors_total` | counter | `plane`, `phase`, `pool`, `ingress_protocol`, `process_boot_nonce` | none | Request phase observations whose outcome was client_error |
| `busbar_request_phase_duration_bin_total` | counter | `plane`, `phase`, `pool`, `ingress_protocol`, `process_boot_nonce`, `upper_bound_ms` | none | Request phase observations per exclusive duration bin, by upper bound in milliseconds (+Inf for the last bin) |
| `busbar_request_phase_duration_count_total` | counter | `plane`, `phase`, `pool`, `ingress_protocol`, `process_boot_nonce` | none | Request phase observations, cumulative since the process booted |
| `busbar_request_phase_duration_seconds` | histogram | `plane`, `phase`, `pool`, `ingress_protocol`, `outcome` | seconds | Request phase duration observations, by plane, phase, pool, ingress protocol and outcome; exported as the request phase count, sum, error and bin counters |
| `busbar_request_phase_duration_sum_us_total` | counter | `plane`, `phase`, `pool`, `ingress_protocol`, `process_boot_nonce` | microseconds | Sum of request phase durations in microseconds, cumulative since the process booted |
| `busbar_request_phase_errors_total` | counter | `plane`, `phase`, `pool`, `ingress_protocol`, `process_boot_nonce` | none | Request phase observations whose outcome was exhausted or error |
| `busbar_request_phase_observations_dropped_total` | counter | `reason` | none | Request phase observations the bounded request store could not record, by reason |
| `busbar_requests_total` | counter | `ingress_protocol`, `pool`, `outcome` | none | Total ingress requests, by ingress protocol, pool, and outcome |
| `busbar_route_policy_rejections_total` | counter | `policy`, `pool`, `status` | none | Requests deliberately rejected by the routing policy's reject verb, by policy name, pool, and status |
| `busbar_route_policy_selections_total` | counter | `policy`, `pool` | none | Requests whose routing policy produced a ranked order, by policy name and pool |
| `busbar_run_rider_unknown_total` | counter | none | none | Money rider ends told to the run book that named no run entry riding in it (never issued, or ended already); counted, nothing marked bound, billed or settled |
| `busbar_run_spend_unposted_total` | counter | none | none | Committed run-final cells this node's admission view did not take (no cell of the bucket held here, a cell already on a later window, or a count that does not fit); the spend is in the store, but this node's cap sees it only when it next installs the bucket |
| `busbar_store_slots` | gauge | `state` | none | Store slot-queue entries by state (free, in_flight, in_doubt, resolved_uncollected, reconcile); the states add up to the pending operations |
| `busbar_tap_notifications_dropped_total` | counter | none | none | Fire-and-forget tap notifications dropped because the in-flight cap was reached |
| `busbar_telemetry_overflow_replays_total` | counter | none | none | Full histogram buffers replayed into the recorder on the request thread because the slot already had two buffers parked or the 8 MiB park budget was spent |
| `busbar_telemetry_request_capture_refusals_total` | counter | `reason` | none | Request telemetry captures refused, by reason |
| `busbar_telemetry_request_cells` | gauge | `state` | none | Request telemetry store cells, by state (reserved or observed) |
| `busbar_telemetry_request_reserved_bytes` | gauge | none | bytes | Bytes reserved by the request telemetry store |
| `busbar_translations_total` | counter | `from`, `to` | none | Cross-protocol translations, by source and target protocol |
| `busbar_unit_refusals_total` | counter | `reason`, `instance` | none | Units that did not complete, by closed reason and plane instance |
| `busbar_upstream_attempts_total` | counter | `pool`, `lane` | none | Upstream call attempts, by pool and lane |
| `busbar_upstream_failures_total` | counter | `pool`, `lane`, `disposition` | none | Upstream failures, by pool, lane, and breaker disposition |
| `busbar_upstream_untrusted_total` | counter | `pool`, `lane`, `trigger` | none | Upstream dials refused as not trusted (a possible interception: the far end's key moved from its pin, or its certificate does not name the host, or it chains to no root the destination trusts), by pool, lane and trigger (pin_mismatch, name_mismatch, unknown_issuer); never counted as an outage |
| `busbar_webhook_logs_dropped_total` | counter | none | none | Request-log webhook deliveries shed because the bounded in-flight delivery cap was saturated |
<!-- metric-catalogue:end -->

## Response headers

Every response header Busbar injects that reveals the gateway (as opposed to a header it relays or translates from an upstream, or one the protocol requires) is an **opt-in toggle under `telemetry.response_headers`, default OFF**. Each one is, in some form, an in-band tell that the request went through Busbar rather than talking to the backend directly, so none of them ship enabled out of the box, and an operator opts in per-header only when the tradeoff (a useful diagnostic vs. a fingerprintable observable) is one they've chosen to accept. The toggle is **restart-to-apply**: it is baked into router middleware composition at boot, so a live `PUT /api/v1/admin/config/settings` stores the new value durably but it only takes effect after a restart (`POST /api/v1/admin/restart` or a supervisor restart). `reload_to_apply` flags the change when you make it live (the settings patch still carries it under its `advanced.response_headers` name).

```yaml
telemetry:
  response_headers:
    server_timing: false   # default
    route_policy: false    # default
    strict_transport_security: { enabled: true, max_age: 31536000, include_subdomains: false, preload: false }   # default
    content_type_options: true   # default
```

The standard **security headers** are the other class under the same block, and they are **on by default**: `Strict-Transport-Security: max-age=31536000` on every answer over a TLS listener (never over plaintext, RFC 6797 §7.2) and `X-Content-Type-Options: nosniff` on every answer. They name nothing about the gateway (any HTTPS origin is expected to send them), so they cost no indistinguishability; each is tuned or switched off in [`telemetry.response_headers`](configuration.md#telemetryresponse_headers). Both are added to every answer the listener sends, whatever produced it (a plane's or an upstream's answer, a refusal, an admin answer), and neither ever replaces a header the answer already carries.

| Header | Toggle | Carries | Fires | Default |
|---|---|---|---|---|
| `Server-Timing: busbar;dur=<ms>` | `telemetry.response_headers.server_timing` | Busbar's OWN added latency (total request wall-clock minus the upstream round-trip), at millisecond precision per the W3C `Server-Timing` spec. | On every response, once enabled, including admin/health/early-error responses that never dispatched upstream (in which case the full request time is reported). | `false` |
| `x-busbar-route-policy: <route id>` and `x-busbar-route-target: <member>` | `telemetry.response_headers.route_policy` (the 1.5.5 `advanced.response_headers.route_policy`, carried by the upgrade) | The id of the route that served the answer, and the name of the member core routed it to as you wrote it (the provider-library entry or the registration). Never a URL, host, address, credential, key id or upstream header. | On every data-plane answer core routed, once enabled. An answer that reached no member (every member failed or none was left) carries `x-busbar-route-policy` only; a request refused before routing (authentication, a key not granted the model) carries neither. | `false` |

These are the only fingerprinting headers. The deciding policy and the answering member are also on the unit record (`GET /api/v1/admin/records`, `hooks` and the attempt's member) and in the request log's `route_policy` field, whether or not the headers are on. Headers that are part of an endpoint's own contract are not toggles: admin responses always carry `X-Request-Id` (it matches `error.request_id`) and `Cache-Control: no-store`, a `429` carries `Retry-After`, and a `401` carries `WWW-Authenticate: Bearer`.

**Why default off.** `Server-Timing` is useful: it is a standard latency probe DevTools and APM tooling already understand. But Busbar is deliberately anti-fingerprinting: an unauthenticated client should not be able to tell it's talking to a gateway rather than the backend directly from response shape alone. `Server-Timing: busbar;dur=…` is an in-band Busbar tell observable on every response, so it stays invisible until an operator explicitly accepts that tradeoff.

**The composition gate (not a runtime check).** Enabling `server_timing` installs an ADDITIONAL middleware layer on the router at boot (mirroring how `limits.max_inbound_concurrent: 0` removes the inbound-concurrency layer entirely rather than checking a flag inside it); when disabled, the layer performing the actual timing (a per-request allocation, a monotonic clock read, and a task-local scope) is never installed at all, so the default-off posture costs nothing per request. A model, MCP or A2A request is served by the data listener straight to its plane rather than through that router; there the same boot-time setting decides per request whether a measurement is started at all, so off still means no allocation, no clock read and no task-local scope. The upstream round trip is recorded by the plane driver's attempt loop, from each attempt's send to the upstream's latest piece before the response head goes out; on failover the answering attempt's round trip is the one subtracted.

## Tracing (the hot-path level policy)

Every per-request span/event lives at the SAME level, set in exactly one place, so it is off by
default and an operator can turn the whole request path on with one env var. The rule this section
documents: **every `#[tracing::instrument]` must carry an explicit `level =` (a
"rogue" instrument with no level silently defaults to INFO, which is always-on on the hot path) and
that level is set in one spot, not re-picked ad hoc at each call site.**

**The one spot: `observability::HOTPATH_LEVEL`.** `crates/busbar-kernel/src/observability/mod.rs`
defines:

```rust
pub const HOTPATH_LEVEL: tracing::Level = tracing::Level::DEBUG;
```

Every hot, per-request span references this constant (or, where the macro's parser requires a
bare identifier rather than a path, imports it and writes `level = HOTPATH_LEVEL`). Raising or
lowering hot-path verbosity for the whole request path is a one-line change to that constant, never
a per-call-site literal. The request path's spans, with their names and fields:

| Span | Fields | Opened by |
|---|---|---|
| `named` | none | an arrival on `/{pool}/v1/messages` |
| `adhoc` | none | an arrival on `/{provider}/{model}/v1/messages` |
| `gemini_ingress` | none | an arrival read as Gemini: an `x-goog-api-key` field, a Gemini action verb in the path (`:generateContent` and the rest), or a path under `/v1/models/` or `/v1beta/models/` |
| `bedrock_converse`, `bedrock_converse_stream` | none | an arrival read as Bedrock (a SigV4 `authorization` field, or a `/converse` path) whose path ends in `/converse` or `/converse-stream` |
| `forward` | `pool`, `ingress`, `op`, `request_id` | every dispatched unit, once it is admitted, beneath its entry span where it has one |
| `forward_once` | `lane` | each dispatch of an exhaustion terminal (a fallback pool's member, the least-bad bypass, a queued slot), beneath `forward` |

The entry is chosen by head fields first (`authorization` with SigV4, then
`anthropic-version`, `anthropic-beta`, `x-goog-api-key`, `x-api-key`), then the path. A request read
as Anthropic opens no entry span. An arrival whose credential is refused (`401`/`403`)
opens no entry span either: as in 1.5.5, where the entry span was the handler's and
authentication ran before it. The kernel names no dialect: each entry span's name and the
request shape that opens it are data the plane states: its head rules as `D_HEAD_SPAN` (a head
field, the first bytes of its value, the span it opens or none, and the routes it is read on, some of
which keep their own span), read in order first, the first whose field the arrival carries deciding;
then `D_ROUTE_SPAN`, one name per route, the route's pattern the shape. An entry span carries no field: a route's `{placeholder}` names are not the
span's (a plane-stated field list is a later interface addition). The kernel builds one callsite per name when it binds the routes
and opens the span around the arrival. `forward` and `forward_once` are the kernel's own. A field
keeps the type tracing-opentelemetry 0.33 gave it: an `i64`, `bool` or `f64` field is typed, and a
`u64` field (`lane`, `request_id`) is its text.

`HOTPATH_LEVEL` is `DEBUG`, not the `tracing::Level::TRACE` variant, because it pairs with the
OTHER half of the one-spot policy: the console filter (`observability::console_filter`) and the
OTLP floor taken from it when the subscriber is installed. Logs are always written to stderr, never
stdout, so stdout stays free for a plane serving its protocol there (the core `--stdio` flag, which serves the one configured plane line route; see [mcp.md](https://github.com/GetBusbar/busbar-plane-mcp/blob/main/docs/mcp.md)). Stderr takes the log filter (default `info`, so hot-path spans are off). OTLP floors at
`DEBUG` unconditionally, specifically so pointing an OTLP-exporting `kind: export` instance at a collector gets
the request-path spans without ALSO having to set `log: debug` and flood stderr with every debug
line in the process. Both stay off at the default `info` filter either way. Set
`log: debug` (or `log: busbar=debug`) to see hot-path spans on the console, or configure an OTLP-exporting export instance
to get them exported without touching the console at all.

**The log filter: `log:` and `--log`.** Busbar has one logging surface, in its own terms:

- `log: <filter>`, a top-level key of config.yaml, is the source of truth. It is reloadable: an
  admin apply or `POST /config/reload` that changes it takes effect at once, without a restart.
  Absent means `info`.
- `--log <filter>` on the command line overrides `log:` for that one run; a reload does not
  replace it.
- `RUST_LOG` is not read. When it is set, the start says so once (`RUST_LOG is set and is ignored`,
  naming `log:` and `--log`); its value is never read or printed.

The console starts at `--log` (or `info`) and takes `log:` as soon as the configuration is read, so
the first few boot lines before that use `--log` or `info`. The admin configuration read
(`GET /api/v1/admin/config`) carries a `log` section: `configured` (the `log:` value as written),
`in_force` (the filter the console uses now), `source` (`default`, `config` or `flag`) and
`flag_overrides`.

| Filter | Console filter |
|---|---|
| absent, empty or blank | `info` for every target |
| one level word: `error`, `warn`, `info`, `debug`, `trace` (any case), or `1`..`5` | that level for every target |
| `off` or `0` | nothing on the console |
| comma-separated `target=level` directives, optionally with one bare level | per-target levels by target prefix; the bare level (default `info`) covers every target no directive names, e.g. `busbar=debug,hyper=warn`, `warn,busbar::request=debug` |

Anything else is one warning that names where the value came from (`log:` or `--log`), the value,
why it does not read and the accepted grammar, and is never fatal: at boot the filter in force is
`info`; on a reload the filter already in force stays. A bare word that is not a level (`busbar`)
is not read as "this target at trace", because a misspelt level would otherwise switch every
other target off. Span and field directives (`[forward]=debug`) are not supported: the filter is a
static per-target table, so every callsite's interest is decided once and cached until the filter
is replaced. The filter stays on the console layer, never the registry, so the OTLP floor above
still holds; OTLP's level is the boot filter's most verbose level, floored at `DEBUG`. Error-level
security notices (the open-relay banner, the inert-keys banner) are written at ERROR and
unconditionally on stderr, so no filter masks them.

**The per-request summary: `busbar::request`.** At `DEBUG`, every unit a plane drives emits one
`request finished` event as it ends (health probes excepted): `request_id` (the `forward` span's),
`unit_id`, `plane`, `ingress`, `op`, `requested` (the entry the request named), `pool` (after any
budget downgrade), `key_id`, `governance` (`admitted`, `downgraded`, `no_key`, `not_admitted`,
`refused`, `off`), `downgraded_to`, `route_policy`, `lane` and `provider` (the last attempt's),
`attempts`, `tried` (every attempt as `lane(provider) status latency outcome[:failover reason]`),
`walk` and `walk_detail` (how the walk ended), `credential` (`none-unchallenged` when a caller-mode
member served a caller with no connection on the uncredentialed first contact, without a challenge, IF
§12.12 C1), `outcome`, `step` and `reason` (a refusal's or
failure's reason code), `status`, `streamed`, `cut`, `latency_ms`, `latency_us`. Fields are native
values; unknown facts are omitted. It never carries a body, a header, a credential or a hook's
message text. `log: info,busbar::request=debug` turns on the summary alone.

Its cost is gated once per unit: below `DEBUG` the unit asks `observability::request::enabled()`
(the `tracing` max-level comparison every disabled `debug!` makes) and carries `None`; nothing is
allocated, timed or formatted. The request path also skips computing disabled span
fields: the `forward` span's pool (a lock and an allocation), the `forward_once` span's lane (a
lock) and each attempt's clock reads run only when those spans are enabled.
**Event macros (`info!`/`warn!`/`error!`) are a documented convention, not lint-enforced.** In the
hot modules (proxy/auth/governance/ingress) every `info!`/`warn!` fires only on an error, rejection,
degraded, or boot/config condition, never on the per-request happy path. The convention: a `debug!`/`trace!`
(hot level) event on the per-request happy path is fine and expected; reserve `info!`/`warn!`/
`error!` for exactly the conditions above: a state an operator running at the default level should
see. Whether a NEW event macro belongs at the hot level is a judgment call (does it fire on every
successful request, or only on a rare/error path?) that a mechanical lint cannot make reliably
without false positives, so it is enforced by review, not CI.

**Enforcement: review.** Every `#[tracing::instrument]` (or bare `#[instrument]`) outside tests states its
`level`. The `xtask` gate that used to fail the build on a level-less attribute was removed from this tree with
the rest of the gate tooling, and no CI check holds the rule today ([what CI checks](ci.md)).

---

### Export loss observation

The root observer distinguishes terminal line loss from capture refusal, audit-integrity failure and retained ciphertext. Its constructor binds each observation to one configured logical instance; generation replacement shares that instance's first-loss state.

| Metric | Labels | Meaning |
|---|---|---|
| `busbar_export_dropped_total` | `instance`, `reason` | Terminally discarded lines; reasons are `queue_full`, `stopped`, `attempts_exhausted`, `refused`, `foreign_destination`, `expired`, `key_unavailable`. |
| `busbar_export_custody_total` | `instance`, `stream`, `level` | Accepted prefix lines at checked `accepted`, `durable` or `indexed` custody. |
| `busbar_export_capture_refusals_total` | `instance`, `reason` | Capture refusal occurrences; reason is `admission_rejected`. |
| `busbar_export_audit_integrity_failures_total` | `instance` | Audit-integrity failure occurrences, independent of later delivery. |
| `busbar_export_held_lines` | `instance`, `reason` | Absolute retained ciphertext lines; reason is `key_unavailable`. Held bytes are not counted as dropped. |
| `busbar_export_disk_faults_total` | `instance`, `fault` | File-sink disk-lane faults, counted on every attempt; fault is `append` (7073), `open` (7074), `retention` (7075), `shift` (7076) or `rename` (7077). The first occurrence of each condition logs once under `busbar::export::loss` (error for `open`/`append`: lines of this export are being dropped; warn for rotation faults: no lines lost), with the plugin's code `BUSBAR-<plugin>-NNNN` only when the plugin declares that number; recovery re-arms it silently. |

An exporter that answers a line set REFUSED or FAILED `F_LIMIT`, or a set whose delivery id cannot be minted, has that set dropped (never kept or re-offered) and counted in `busbar_export_dropped_total` under `refused`; this includes `events` (audit) sets, whose rows are already durable in the store, so the export loses a copy, not the record, and the instance's next set of any stream is still delivered.

The first loss or failure retains its original timestamp, class and count until native audit confirms it. Later observations continue updating metrics without manufacturing additional first-loss records. A failed notification does not require a later request to retry. BUSBAR-2052 reports the first observation; BUSBAR-2053 reports unconfirmed evidence or a callback after producer quiescence. These coded warnings remain visible on stderr and are excluded from exported events and trace records, including events attached to an ordinary exported span.

The reservation bound is the native audit pending-queue bound, currently 256 logical names. Removed instances with unresolved evidence retain their reservation, and a retiring producer keeps its cell alive until it stops. A candidate configuration that cannot reserve all required names is refused atomically while the current generation continues. This can temporarily prevent configuration admission during an audit outage. It does not evict evidence or refuse customer content to obtain a reservation.

The serving generation injects its reserved observer into every export producer and retains the generation guard. Shutdown quiesces those producers before closing observer intake, then confirms retained evidence before native writer retirement. Unresolved evidence or late callbacks are reported as an incomplete shutdown.
