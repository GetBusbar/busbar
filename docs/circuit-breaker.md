# Circuit breaker

Busbar attributes every upstream failure to a cause, benches only the target at fault, and recovers it automatically with a single-flight probe. This page covers the breaker's scope, how failures are classified, the state machine, trip conditions, cooldown, and configuration.

The breaker runs on **all three planes**: a pool member on the models plane, an MCP tool server, an A2A agent. Most of this page is written in the models plane's vocabulary (pools, lanes and cells) because that is where member selection lives; [the breaker on the MCP and A2A planes](#the-breaker-on-the-mcp-and-a2a-planes) covers what is the same (everything about health and reroute-before-first-byte) and what is deliberately different (an accepted A2A task is pinned to its member — failover there is an admission-time choice, never a migration).

Cross-references: [Pools](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/pools.md) (structure) · [In-flight failover](/docs/failover/) (what happens when a lane trips) · [Configuration](/docs/configuration/) (field reference) · [MCP](https://github.com/GetBusbar/busbar-plane-mcp/blob/main/docs/mcp.md) and [A2A](https://github.com/GetBusbar/busbar-plane-a2a/blob/main/docs/a2a.md) (the two other planes this breaker runs on, and what each returns when a target is tripped).

## Concepts: pools, lanes, and cells

> New to pools? The [**Pools**](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/pools.md) guide covers what a pool is, how member selection works, the full config reference, and copy-paste recipes. This section is the short version, focused on how the three terms map to the circuit breaker below.

Three terms underpin everything else.

**Lane**: one model on one provider. A lane has a concurrency semaphore (`max_concurrent`), an optional lifetime budget (`max_requests`), and health state. A lane is declared with a `models:` entry and backed by exactly one provider.

**Pool**: a named, weighted set of member lanes. Pools are optional; you can route to a model directly. A request routed to a pool is dispatched to one member at a time, with automatic failover if the chosen member is unhealthy or fails.

**Breaker state**: the circuit-breaker runtime state (`Closed` / `Open` / `HalfOpen`, failure streak, cooldown deadline, trip count, and active-probe health verdict) is **shared per lane** (`LaneStats` per configured member lane). A lane that belongs to multiple pools shares one breaker state across every pool and direct route that uses it, while each pool supplies its own `breaker:` threshold and cooldown parameters (`consecutive_n`, `base_cooldown_secs`, `max_cooldown_secs`) when recording outcomes from walks through that pool.

The split matters for operator decisions:

| Concern | Scope | Implication |
|---|---|---|
| Concurrency cap (`max_concurrent`) | Lane-global | Aggregated across every pool the lane belongs to. |
| Lifetime budget (`max_requests`) | Lane-global | A budget-exhausted lane is unusable everywhere. |
| Breaker runtime state (Open/Closed/HalfOpen, streak, cooldown) | Shared per lane | A lane tripped in pool A is also skipped in pool B and on direct routes until its cooldown expires or a probe/request succeeds. |
| Breaker thresholds (`breaker:` config) | Per pool | Each pool can supply its own `consecutive_n`, `base_cooldown_secs`, and `max_cooldown_secs` when recording failures on that lane (direct routes use the defaults `(3, 15, 120)`). |
| Weighted selection turn state | Per pool | Each pool advances its own selection order independently. |

Direct routes (`POST /<model>/v1/messages`) and the ad-hoc route (`POST /<provider>/<model>/v1/messages`) share the same lane state (`LaneStats`) and `/stats` row as pools that include that lane, using the default breaker settings `(consecutive_n: 3, base_cooldown_secs: 15, max_cooldown_secs: 120)`. A succeeding active health probe clears the lane's failure streak, cooldown, and backoff state.

---

## What is per-pool vs lane-global

Breaker runtime state (open/closed/half-open, failure streak, cooldown deadline, backoff counter, and active-probe `unhealthy` flag) is stored **per lane** in `LaneStats`, alongside the lane's lifetime budget (`max_requests`) and in-flight counter. When a lane trips, it is benched across every pool that references it.

What **is** per-pool: the pool's configured `breaker:` parameters (`consecutive_n`, `base_cooldown_secs`, `max_cooldown_secs`), its `failover:` budget (`max_hops`, `timeout_secs`, `exclusions`), its `on_exhausted` fallback set, and its member selection turn counter.

## Disposition pipeline: how failures are classified

Before the breaker records anything, every upstream outcome runs through a two-stage classification pipeline.

**Stage 1: protocol normalization.** The per-protocol reader extracts a raw error signal: HTTP status, provider JSON error code (if any), and a `Retry-After` value (if the upstream sent one).

**Stage 2: `classify` → Disposition.** The raw signal is mapped to one of these outcomes, using the lane's configured `error_map` (provider JSON codes → disposition) first, then HTTP-status fallback:

| Disposition | What triggers it | What the breaker does |
|---|---|---|
| `TransientUpstream` | 5xx (including 529), 429, 408, a 3xx redirect (never followed), network error, timeout | Records a failure; drives trip evaluation. |
| `HardDown` / Auth (`401`, `403`) | `401`, `403` | In the live engine (`busbar-engine`), `401` and `403` served responses leave the lane neutral (`leave_lane_neutral`) rather than arming a 30-minute sticky hard-down cooldown. Caller-owned credentials (passthrough) never penalize the lane. |
| `ClientFault` | 4xx other than 401/403/408/429 | Relayed verbatim; lane records nothing (the request was bad, not the upstream). |
| `ContextLength` | Provider signals context-length exceeded. The built-in code detection applies on 400/413 only; an operator `error_map` mapping to `context_length` applies on any non-5xx status | No lane penalty; the refusing member is left out of the rest of this request and the walk continues with the next member (see [context-length failover](/docs/failover/#context-length-failover)). |

One important guard: a `context_length` mapping in `error_map` is **suppressed on any 5xx**, so a provider returning 500 with a body that mentions `context_length` is still classified as `TransientUpstream`. This prevents a misconfigured or adversarial backend from masking an outage as a context-limit.

## Breaker state machine

<svg viewBox="0 0 720 340" role="img" aria-label="Breaker state machine: Closed trips to Open when consecutive_n consecutive failures are reached; Open becomes HalfOpen when the cooldown expires; HalfOpen returns to Closed if the next attempt succeeds, or back to Open with a doubled cooldown if it fails." style="width:100%;height:auto;max-width:720px;font-family:ui-sans-serif,system-ui,sans-serif;">
  <defs>
    <marker id="brk-arw" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0,0 L10,5 L0,10 z" fill="#94a3b8"/>
    </marker>
    <marker id="brk-ok" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0,0 L10,5 L0,10 z" fill="#a3e635"/>
    </marker>
    <marker id="brk-fail" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0,0 L10,5 L0,10 z" fill="#f87171"/>
    </marker>
  </defs>
  <rect x="0" y="0" width="720" height="340" fill="#111a2e"/>
  <!-- nodes -->
  <rect x="48" y="48" width="180" height="64" rx="12" fill="#16210b" stroke="#a3e635" stroke-opacity="0.5" stroke-width="2"/>
  <text x="138" y="80" text-anchor="middle" fill="#bef264" font-size="16" font-weight="700">Closed</text>
  <text x="138" y="99" text-anchor="middle" fill="#bef264" font-size="11">healthy, serving</text>
  <rect x="492" y="48" width="180" height="64" rx="12" fill="#2a1416" stroke="#f87171" stroke-opacity="0.55" stroke-width="2"/>
  <text x="582" y="80" text-anchor="middle" fill="#fca5a5" font-size="16" font-weight="700">Open</text>
  <text x="582" y="99" text-anchor="middle" fill="#fca5a5" font-size="11">tripped, skipped</text>
  <rect x="270" y="236" width="180" height="64" rx="12" fill="#2a2410" stroke="#fbbf24" stroke-opacity="0.55" stroke-width="2"/>
  <text x="360" y="268" text-anchor="middle" fill="#fcd34d" font-size="16" font-weight="700">HalfOpen</text>
  <text x="360" y="287" text-anchor="middle" fill="#fcd34d" font-size="11">cooldown elapsed</text>
  <!-- Closed -> Open -->
  <line x1="228" y1="80" x2="486" y2="80" stroke="#94a3b8" stroke-width="2" marker-end="url(#brk-arw)"/>
  <text paint-order="stroke" stroke="#111a2e" stroke-width="5" stroke-linejoin="round" x="357" y="70" text-anchor="middle" fill="#e6edf7" font-size="12" font-weight="600">streak &gt;= consecutive_n</text>
  <!-- Open -> HalfOpen -->
  <path d="M540,112 Q470,160 452,236" fill="none" stroke="#94a3b8" stroke-width="2" marker-end="url(#brk-arw)"/>
  <text paint-order="stroke" stroke="#111a2e" stroke-width="5" stroke-linejoin="round" x="470" y="176" text-anchor="middle" fill="#e6edf7" font-size="12" font-weight="600">cooldown expires</text>
  <!-- HalfOpen -> Closed -->
  <path d="M270,258 Q168,202 150,116" fill="none" stroke="#a3e635" stroke-width="2" marker-end="url(#brk-ok)"/>
  <text paint-order="stroke" stroke="#111a2e" stroke-width="5" stroke-linejoin="round" x="176" y="182" text-anchor="middle" fill="#bef264" font-size="12" font-weight="600">attempt succeeds</text>
  <!-- HalfOpen -> Open (fail) -->
  <path d="M452,272 Q642,236 582,116" fill="none" stroke="#f87171" stroke-width="2" stroke-dasharray="5 4" marker-end="url(#brk-fail)"/>
  <text paint-order="stroke" stroke="#111a2e" stroke-width="5" stroke-linejoin="round" x="632" y="204" text-anchor="middle" fill="#fca5a5" font-size="12" font-weight="600">attempt fails</text>
  <text paint-order="stroke" stroke="#111a2e" stroke-width="5" stroke-linejoin="round" x="632" y="220" text-anchor="middle" fill="#fca5a5" font-size="11">(doubled cooldown)</text>
</svg>

**Closed**: the lane is healthy and receives traffic. Failures increment the lane's consecutive failure streak (`streak`), error counter (`err`), and (when any pool using the lane is in `error_rate` mode) the sliding outcome window.

**Cooling** (soft cooldown): when `soft_cooldown` is enabled (the default for multi-member sets on planes that do not declare `FB_TRIP_ONLY`), a sub-threshold failure benches the lane temporarily without tripping it open. Subsequent failures while cooling still count toward the trip threshold, and a failure after the soft cooldown expires escalates deterministically with the streak (`min(base_cooldown_secs * 2^(streak - 1), max_cooldown_secs)`). `/stats` reports this state as `breaker_state: "cooling"` with `usable: false`.

**Open**: the lane is tripped and skipped during member selection until its cooldown expires (`now < cooldown_until_ms`). Requests during this period fail over to another member or fall through to the pool's `on_exhausted` handling.

**HalfOpen**: when the cooldown expires (`now >= cooldown_until_ms`), the lane becomes eligible again for selection for a single recovery probe. `/healthz`, `/readyz`, and `/stats` reads are side-effect-free. If the probe succeeds, the lane recovers to Closed (clearing `streak`, `cooldown_until_ms`, the outcome window, and the backoff counter). If it fails, the lane returns to Open with a doubled cooldown.

## Trip conditions

Configure per pool with `breaker.trip`. Two trip modes are supported:

- **`consecutive`** (default when `breaker:` is omitted or `trip.mode` is omitted with no error-rate fields): trips after `consecutive_n` consecutive failures (default `3`, must be `>= 1`).
- **`error_rate`**: trips when at least `min_requests` outcomes (default `5`, must be `>= 1`) have been observed in the last `window_secs` seconds (default `30`, must be `>= 1`) and `errors / total >= threshold` (default `0.5`, must be in `(0.0, 1.0]`). If `trip.mode` is omitted but any of `threshold`, `window_secs`, or `min_requests` is written, `error_rate` is inferred for 1.5.5 compatibility.

```yaml
breaker:
  soft_cooldown: true     # default: true for multi-member sets (unless FB_TRIP_ONLY), false for single-member
  trip:
    mode: consecutive     # or: error_rate
    consecutive_n: 3      # consecutive mode: trip after 3 consecutive failures (>= 1)
    # window_secs: 30     # error_rate mode: sliding window in seconds (>= 1)
    # threshold: 0.5      # error_rate mode: error fraction in (0.0, 1.0]
    # min_requests: 5     # error_rate mode: minimum outcomes before evaluating (>= 1)
```

Invalid or out-of-range `breaker:` settings (including unknown `trip.mode` values, `0` counts or cooldowns, `max_cooldown_secs < base_cooldown_secs`, or `threshold` outside `(0.0, 1.0]`) are refused at load with `BUSBAR-3110`.

## Cooldown and backoff

When a failure causes `streak >= consecutive_n` while the lane is not already cooling down, the lane opens with deterministic exponential backoff based on the number of trips since the last successful recovery (`benched`, shift exponent capped at 20):

```
cooldown_secs = min(base_cooldown_secs * 2^trips_since_recovery, max(max_cooldown_secs, 1))
```

On the first trip after a healthy period (`trips_since_recovery == 0`), the cooldown is `base_cooldown_secs` (default `15` seconds). Each subsequent trip without an intervening success doubles the cooldown (`30`s, `60`s, `120`s) up to `max_cooldown_secs` (default `120` seconds). A successful request or active probe resets `streak`, `cooldown_until_ms`, and `trips_since_recovery` back to zero.

Two important implementation details in the live engine:

- **No jitter**: the lane cooldown formula above is deterministic; no random jitter is added to `cooldown_until_ms`.
- **An upstream `Retry-After` holds the lane**: a valid `Retry-After` (delta-seconds or HTTP-date) on a failure charged to the lane benches it until that time, bounded by `limits.max_honored_retry_after_secs`, even below `consecutive_n`. The hold is lane state, so every pool that uses the lane skips it, and neither a concurrent success nor a health probe clears it early.

Default cooldowns (when `breaker:` is omitted or fields are omitted): `base_cooldown_secs: 15`, `max_cooldown_secs: 120` (`base_cooldown_secs` is floored at `1`).

## Auth, billing, and transient faults

**Transient** faults (5xx / timeout / rate-limit / network / 3xx redirect on gateway-owned credentials) increment the lane's `err` and `streak` counters. Once `streak >= consecutive_n`, the lane opens with the exponential cooldown above and self-recovers on a succeeding request after cooldown expiry or a succeeding active probe.

**Auth and billing responses (`401`, `403`)**: in the live engine (`crates/busbar-engine/src/exchange.rs`), `401` and `403` responses on served attempts leave the lane **neutral** (`leave_lane_neutral`) rather than arming a 30-minute sticky hard-down cooldown. While `limits.hard_down_cooldown_secs` is still validated (`>= 1`) at config load, the lane breaker does not apply a separate sticky hard-down state.

- **Passthrough credentials**: a `401`, `403`, or `429` on an attempt carrying the caller's own credential (passthrough / BYOK) is treated as the caller's fault (`callers_fault`), so the breaker records nothing and one caller's bad key or exhausted quota never benches a shared lane.
- **`/stats` reporting**: `/stats` always reports `dead: false` and `dead_reason: ""` for lanes (it does not report `"upstream hard-down"`). When a lane is tripped, `/stats` shows `usable: false`, `breaker_state: "open"`, `availability: "breaker_open"`, a non-zero `cooldown_remaining_s`, and the current `streak`. When a lane is in a below-threshold soft cooldown, `/stats` shows `usable: false`, `breaker_state: "cooling"`, `availability: "breaker_open"`, and a non-zero `cooldown_remaining_s`.

## Not trusted is not an outage

A destination whose far end is not the one you configured is refused at its TLS handshake, before
any byte of the request is sent, and the refusal is a hard, stated reason rather than a fault the
breaker counts. Three triggers raise it:

- `pin_mismatch`: the far end presents a key other than the one pinned for it (`tls.pin_spki`, or a
  `pin_spki_sha256` in `outbound.tls.destinations`): its key moved from its pin.
- `name_mismatch`: the far end's certificate chains to a root Busbar trusts for it but does not name
  the host the destination is written at.
- `unknown_issuer`: the far end's certificate chains to no root Busbar trusts for the destination
  (the CA configured for it under `outbound.tls`, or the bundled public roots). This is what a
  TLS-intercepting proxy with its own CA presents, even on a pinned destination (the chain is checked
  before the pin), and what a chain whose intermediate the far end does not send looks like.

Any of them may be an interception, so it must never look like an outage, and it never trips the breaker.
The member is not charged and records no transient failure. It is put on its own self-closing
**not-trusted hold** instead (reason word `untrusted`): the pool passes it over for the breaker's own
cooldown (`base_cooldown_secs`, doubling on each repeat up to `max_cooldown_secs`; the defaults where
no `breaker:` block grades the pool), then one request re-dials it. A re-dial that verifies lifts the
hold; one refused again holds it again, longer. A wrong certificate so costs one handshake per
cooldown, not one per request. The hold is never a fault: it trips nothing, counts no error, and a
pool that has not met the far end dials it on its own (and is held in turn). The walk moves on to
another member, which may still serve. When every member the walk tried was refused as not trusted,
or is held out as not trusted, the caller gets **`403`**, refusal `R_NOT_TRUSTED` (the text is "the counterparty
is not trusted", the unit's reason is `untrusted`), with no `Retry-After`, because a retry meets the
same far end. When the walk also met a member that failed for another reason (it was down or passed over with its breaker
open, timed out, refused the connection) and none served, the caller gets the ordinary `503` with its usual
`Retry-After`; the not-trusted member is still audited and counted, and still not charged. Without
this rule the caller would get a `503` "no upstream is available", and once
the breaker opened that `503` would hide the cause.

The operator sees:

- one durable audit record per refused handshake, `egress.tls_verification_failed` (diagnostic
  [BUSBAR-5047](diagnostics.md#egress-tls-verification-failed)), whose resource names the dialled
  host, the `trigger`, the matched `outbound.tls.destinations` entries, the operator anchors in force
  and the repeats its one-a-minute limit (per host and trigger) held since the previous record
  (`suppressed=<n>`);
- the WARN log line `upstream_untrusted` (log target `busbar::audit`), naming the `member_set`, the
  `member`, the `trigger` and the handshake's own words in `detail`. It is a log line, not an audit
  record: the record above is the only durable one;
- the counter `busbar_upstream_untrusted_total{pool, lane, trigger}` (`pool` is the member-set label
  word of the plane, the same one `busbar_failovers_total` carries), which is worth alerting on at
  any increase, plus `busbar_failovers_total{reason="untrusted"}`;
- the lane's `/stats` `dead_reason` reading `untrusted (<trigger>): <the handshake's words>` while the
  hold stands, with `usable: false`, `breaker_state: "open"` and the hold's `cooldown_remaining_s`.
  It clears when a re-dial verifies. `dead` stays `false`, and the reason is never
  `upstream hard-down`.

Other certificate failures, such as an expired or not-yet-valid certificate or a CA certificate served
as the leaf, are ordinary connection-security failures of the destination and are handled as
transient faults. Such a failure still writes its `egress.tls_verification_failed` record, with
`trigger=other`; a protocol fault or a dropped connection writes none. Revocation is not checked on an
upstream dial: no CRL or OCSP response is consulted.

The not-trusted class covers the member walks of a plane (upstreams, pools and registrations dialled
through their member route). A plugin's own outbound connection (a need it opens itself) has no
member to refuse: a certificate or pin that does not verify fails that connection as an ordinary TLS
failure, and its evidence is the same `egress.tls_verification_failed` record (BUSBAR-5047), with
its trigger.

To clear it, confirm the far end really is yours. If the server's key was rotated, write its new
key into the pin. If the host moved, write the destination at the host its certificate names. If the
server's certificate is issued by a private CA, list that CA under `outbound.tls.destinations` for the
host. If none of these changes was expected, treat the event as an interception.

## Circuit breaker configuration

The breaker is configured per pool with a `breaker:` block: the consecutive failure trip threshold (`trip.consecutive_n`, default `3`) and the cooldown bounds (`base_cooldown_secs`, default `15`; `max_cooldown_secs`, default `120`) that shape the exponential backoff described above. Every field is optional; omitting the block uses all defaults, and there is no inheritance between pools. Each pool supplies its own `breaker:` settings when updating the lane's shared `LaneStats` state.

The field-by-field reference (every `breaker` key with its type, default, and behavior) lives in one place: **[Configuration → `breaker`](/docs/configuration/#breaker)**. This guide stays conceptual so the two never drift.

---

## The breaker on the MCP and A2A planes

An upstream that is hard down does not only fail. It fails **slowly**. Without a breaker, every call to a tool server whose auth was revoked or whose billing lapsed pays the full request timeout before it can fail: latency burned on a known-dead upstream, a concurrency slot held while it burns, retries piling onto a server that is already struggling, and no operator signal that anything is wrong. The operator finds out from a user complaint.

So the breaker is not an LLM-plane feature that MCP and A2A borrow. It is keyed on the **target** a request is about to reach, and a target is whatever the plane addresses: a `(pool, lane)` cell on the models plane, one registered tool server on MCP, one registered agent on A2A.

In 1.6.0 the breaker covers the MCP client leg (both transports) and the A2A relay (all three bindings). Every registered tool server and agent has its own cell on the one core breaker. A failing target trips on the same thresholds the models plane uses. A tripped target is refused in milliseconds: MCP answers `503` + `Retry-After` + a JSON-RPC error (never an `isError` tool result, because the call never happened), and A2A answers the submission `rejected` with a task id to poll. Recovery is the same single-flight half-open probe. The failover pools below (`tools.pools`, `agents.pools`) are consulted at dispatch through the same failover walk. A tools/call to a pooled server whose primary is tripped, or cannot be connected to, is rerouted to its verified twin before the first byte. A fresh A2A submission to a pooled agent is walked the same way at admission. Two things stay narrower than pre-write rerouting: once request bytes have been written, a call is moved to another member only on a confirmed pre-execution refusal (`429`, `503`, `529`, or auth/billing/context-length), never on an indeterminate transport drop, timeout, redirect, or generic `500`, and an accepted A2A task stays pinned to the member that accepted it.

**A failure that did not trip the cell does not bench it, and on these planes that is a difference from the models plane rather than an omission.** The `TransientUpstream` rule is stated as one sentence with two halves — drive trip evaluation *and* re-arm an exponential cooldown; **fail over** to the next candidate. On an LLM pool the cooldown is the *deprioritisation* half: it says "prefer a sibling for a while", and the failover half is what keeps the caller served while it lasts. These planes ship both halves, but the failover half only reaches a target an operator put in a `tools.pools` or `agents.pools` failover pool, and the **unpooled single registration is the canonical case** — so on a degenerate single-member cell the same cooldown would mean "refuse **every** caller of this server for the next 15–120 seconds", handed out after **one** transient blip, on a cell whose own trip predicate had just declined to trip, and rendered to the caller as `-32030` … *"open after repeated failures"*. So the MCP and A2A cells refuse on a **trip** and nothing less: the published predicate, `error_rate >= 0.5` over at least `min_requests` outcomes in the 30-second window. An upstream's own `Retry-After` is still honoured, for as long as the upstream asked for — that is the upstream's backpressure, not Busbar inventing an outage. On the models plane, where the walk always has somewhere else to go, the sub-threshold cooldown is unchanged. The plane states this posture itself (its describe fact `FB_TRIP_ONLY`; core names no plane), and it holds for every cell of that plane's seat. A **pooled** MCP or A2A cell inherits the plane setting rather than the LLM one — this is a per-breaker choice, not a per-cell one — so the walk selects past a pooled member only once that member's own cell has actually **tripped**, never on a sub-threshold bench. An **unpooled** registration has no verified twin to select, so a trip there is a refusal rather than a movement: "reroute" on these planes means *the walk chose a different member of a pool you declared*, and it never means Busbar found somewhere else to send a call on its own.

### What is identical

The Closed → Open → HalfOpen state machine, consecutive-failure tripping (`consecutive_n`, default `3`), deterministic exponential cooldown (`base_cooldown_secs`, default `15`; `max_cooldown_secs`, default `120`), and recovery on the next succeeding attempt or active probe. There is **one** lane breaker implementation in `busbar-engine` (`LaneStats`, shared per configured member lane), and a tool server or an agent is a lane like any other. No second state machine was written for these planes and none should be.

**There is one place to configure a breaker, and it is the pool's own `breaker:` block** (`pools.<pool>.breaker:`, or `<section>.pools.<pool>.breaker:` for a `tools:` or `agents:` pool). There is no `breaker:` key on a `tools:` or `agents:` registration: those entries reject unknown keys, so a `breaker:` written there fails at boot naming the key. A pool of `tools:` or `agents:` entries takes the same `breaker:` block an LLM pool does (same keys and defaults when absent) and applies those thresholds when updating its members' lane breaker state. An unpooled registration runs on the built-in defaults `(3, 15, 120)`.

### Failover on MCP and A2A: the same server, deployed twice

Two different vendors' servers are not interchangeable: a tool is namespaced to the server that exports it. The case operators actually run is different: one MCP server image in two regions, a hosted instance beside a self-hosted twin, one agent registered twice against the same card. That is what these failover pools are for.

They are **opt-in**; declaring none means one registration, one destination, no failover. Each plane's pools live under the reserved `pools` sub-key of that plane's own section, and the section a pool is written in is its plane:

```yaml
tools:
  format: 2
  servers:
    search-eu: { url: https://eu.search.example/mcp, pin: { mechanism: cert_spki, key: "sha256/…" } }
    search-us: { url: https://us.search.example/mcp, pin: { mechanism: cert_spki, key: "sha256/…" } }
  pools:
    search:
      members: [search-eu, search-us]   # ORDERED; the first is the primary

agents:
  format: 2
  agents:
    planner-eu: { url: https://eu.planner.example/a2a, pin: { mechanism: unpinned } }
    planner-us: { url: https://us.planner.example/a2a, pin: { mechanism: unpinned } }
  pools:
    planner:
      members: [planner-eu, planner-us]
```

A section pool accepts member-set fields (`members:`, `weights:`, `tier:`, `attempt_timeout_ms:`, `failover:`, `on_exhausted:`, `affinity:`, `breaker:`, `upstream_credentials:`, `member_granted:`), with member-list validation under BUSBAR-3105; a pool of one member is a pool. Its `hooks:` list is refused (BUSBAR-3127), as is any key no member set knows. A member must be a registration of the same section, a registration may sit in at most one pool, and a pool's name may not collide with a registration id (they share the breaker keyspace). A plane pool written in the top-level `pools:` map is read as an LLM pool, so its members are refused as unknown models.

#### Interchangeability is CHECKED, not claimed

This is the part that makes it safe. Naming two servers in a pool is **not** what makes them interchangeable. busbar compares the fingerprints it already computes — the approved tool schema digest on MCP, the approved canonical card fingerprint on A2A — and moves a request between two candidates only when those pins **agree**.

- Same image in two regions ⇒ same schemas, same descriptions, **same fingerprint** ⇒ interchangeable, provably.
- Two different vendors' `search` tools ⇒ different fingerprints ⇒ **refused**, with both digests named.
- A registration with nothing approved yet ⇒ never matches, not even another unapproved one. Two unknowns are not one fact.

The operator is asserting only *"these names are the same deployment"*, and that claim is verified before a single request moves. Failing over between genuinely different tools could hand a model a tool carrying different instructions, which is a confused deputy; it is refused rather than defaulted.

#### A REROUTE IS NOT A RETRY, and the difference is the safety rule

| movement | did the upstream confirm non-execution? | default |
|---|---|---|
| open breaker or pre-write connect/TLS failure (**reroute**) | yes (nothing sent) | **allowed** |
| explicit pre-execution refusal (`429`, `503`, `529`, auth/billing/context-length) | yes (confirmed refusal) | **allowed** |
| indeterminate post-write drop, reset, head timeout, `3xx`, or generic `500` (**replay**) | no | **refused** |

When the breaker is Open or a dial/TLS handshake fails before any request byte is written, the request never reached the upstream, so sending it to an equivalent deployment duplicates nothing. Explicit pre-execution refusals (`429`, `503`, `529`, auth/billing/context-length) also confirm the upstream did not execute the request and fail over safely.

Once request bytes **have** been written and the transport drops, resets, or times out before any response head arrives, or the upstream returns a redirect (`3xx`) or generic `500`, moving the request is an indeterminate repeat of work an upstream may already have done (RFC 9110 §9.2.2). `send_email` is not replayed. `charge_card` is not replayed. Busbar records the breaker failure and stops the walk: core returns `502` (or `504` on response-head timeout) on transport failures, redirects, and non-saving `500` attempts, while a plane that retains or renders the `500` returns the provider's response to the caller.

The two rules compose, and the composition is the whole safety story: **move a call only when the pins match AND non-execution is confirmed (nothing written, or an explicit pre-execution refusal).**

#### What the breaker buys when there is nowhere to go

For a single registration with no pool, unchanged: **failing fast instead of failing slowly**, and an operator-visible reason why.

Both planes use the same breaker admission as the models plane: the MCP dispatch path walks a `tools.pools` pool's members before every leg, and the A2A ingress walks an `agents.pools` pool at submission admission. A pool is validated at boot and consulted at dispatch. A single-member pool is valid and has nowhere to fail over to. An empty member list is refused. Boot also refuses a pool whose name collides with a registration in its plane or whose member names no registration in that plane (BUSBAR-3127).

### What a tripped target returns: MCP

A tripped tool server is refused before any socket is opened, and core's walk is what refuses: the caller gets **core's status, `503`**, with a **`Retry-After`** header that core stamps from the cell's own remaining cooldown: an exact number rather than a guess, the same shape budget rejection already uses with `429`. The body is a **JSON-RPC error** with code **`-32000`** (the tools plane's one implementation-defined refusal code) and core's message, `no upstream is available for this request`. It carries **no `data` member and no `result` member**: the body does not name the server or repeat the wait, so read the wait from `Retry-After`. A call the walk dispatched and then cut at the server's `timeout:` is answered the same way.

The breaker is consulted before any socket, immediately after the authorization gate and before the dispatch loop. [MCP](https://github.com/GetBusbar/busbar-plane-mcp/blob/main/docs/mcp.md#what-a-tripped-upstream-returns) carries the full response.

**It is an error, never a tool result with `isError: true`.** MCP's `isError` means *the tool ran and it failed*. A tripped breaker means *the call never happened*. Returning the second as the first tells the calling model that a tool executed and reported a failure. The model then reasons from a lie, and may report that false result onward as fact. The reserved JSON-RPC codes are each wrong for a specific reason: `-32603` internal error blames Busbar, `-32601` method-not-found says the tool does not exist when it does, and `-32602` invalid-params blames the caller.

### What a tripped target returns: A2A

A tripped agent is refused before the socket is opened: core's status, **`503`**, with the same exact **`Retry-After`**.

A2A has what MCP lacks: task state is first class. A fresh submission to a tripped agent ends the task **`rejected`**, not `failed`, and the refusal names that task's id so the caller has a task to read. The error body carries core's message (`no upstream is available for this request`). On the JSON-RPC binding the error code is **`-32000`** and `error.data` holds two entries: an entry with `reason: "UNAVAILABLE"` and a `google.rpc.ResourceInfo` whose `resourceName` is the task id. On the REST binding the error's `code` is `503` and the same two entries sit in `error.details`. A verb naming an *existing* task is different: the task lives at exactly one backend and a tripped backend must not end it, so the verb gets the refusal and the row keeps its last-known state. [A2A](https://github.com/GetBusbar/busbar-plane-a2a/blob/main/docs/a2a.md#what-a-tripped-agent-returns) carries the full response.

The two states are different claims and the spec gives us both. `failed` means we tried and it broke. `rejected` means **we did not accept this work**, which is literally what a breaker refusing to start a call has done. The caller still gets a task id to poll and correlate, so it loses nothing, and **the calling agent decides whether and when to retry.** Busbar does not invent a retry schedule on another agent's behalf.

### What the operator sees

On all three planes, lane breaker state is reflected in `/stats` and in the `busbar_lane_state` and `busbar_breaker_trips_total` metrics, and on MCP and A2A the caller receives the plane's refusal response described in the two sections above. Note that the current engine (`busbar-engine`) updates lane breaker counters atomically without emitting separate `BUSBAR-5038` or `BUSBAR-5039` warning log lines on each trip.

Where the target is a member of a pool the operator declared, the refusal above is not what the caller gets: the walk selects the next verified member of that same pool and the call is served. A refusal is what remains when there is no such pool, or when every member of it is tripped.

---

## Plugin instances

A plugin instance (auth, store, secret, hook, export, plane or transport) is guarded by a breaker of its own, which is not the lane breaker above. Its rule is fixed and takes no settings:

- **It opens** on a panic caught at the plugin boundary, on the third broken-contract answer in a row (each within two seconds of the one before), or when one entry holds a thread for 30 seconds.
- **It is served again** once two seconds have passed since the last fault and every hung call has returned. There is no doubling and no recovery probe: the next call is an ordinary one, and a fault opens it again.
- **It is stopped, not opened,** on integrity evidence (a forged or foreign token). A stopped instance stays refused until a restart, or a reload that opens it again from a verified image.

A slow call that returns is not a fault. Each change is one line in the log, naming the kind and the instance.

While an instance is open (or stopped), its callers are refused before the plugin runs, and each kind answers as it answers any failed call, fail closed: an auth provider gives no verdict, so the request is answered `503` with `Retry-After` and never admitted or `401`; a store is unavailable under the 2 s stall rule; a secret does not resolve; a hook applies its configured `on_error` (the shipped default is `nothing`, so the request passes unchecked, and `reject` for a `prompt: rw` hook and an output gate; set `on_error: reject` to refuse it); an export batch is counted lost; a plane's routes answer `503` with `Retry-After` = the remaining cooldown; a transport member is down for the walk, and the member's own breaker then acts as for any dial failure.

`plugins.breakers` is refused in this release: see [Configuration → `plugins.breakers`](/docs/configuration/#pluginsbreakers).

---

## Active health probing

By default, Busbar learns a lane is healthy or sick entirely from real traffic outcomes (passive health). Active probing adds a background scheduler, configured per provider under `health:`, that sends periodic probe requests to check lanes independently of organic traffic.

Only **`mode: active`** schedules background probes in the current engine:

- **`none`** (default): no probing; pure passive health from organic traffic.
- **`active`**: probe every lane of the provider on a fixed interval (`interval_secs`, default `30`, floored at `1`), including healthy ones, so a silently-dark backend is marked unhealthy before organic traffic hits it. Sends a probe request per interval.
- **`dead`**: currently unsupported as a separate scheduler mode; setting `mode: dead` behaves the same as `none` and schedules no probes.

The field reference (`mode`, `interval_secs`, and the fixed 5-second probe timeout) lives in **[Configuration → Health probing](/docs/configuration/#health-probing)**.

Probe behavior:

- All active probes run on a shared background scheduler loop (`busbar-probes`), with each lane's first probe scheduled one `interval_secs` after startup or reload. Missed ticks are skipped rather than burst.
- Each probe attempt uses a fixed 5-second timeout (`PROBE_TIMEOUT` in `crates/busbar-engine/src/probe.rs`); per-provider `timeout_secs` is not wired into the prober.
- A succeeding probe clears the lane's `unhealthy` flag and recovers the lane (`recover()`, clearing `streak`, `cooldown_until_ms`, and the backoff counter). The lane's lifetime `ok` counter counts served requests only.
- A failed probe sets the lane's `unhealthy` flag (removing it from selection in `lane_usable`) and increments `streak` until a subsequent active probe succeeds.
- A provider with `api_key: none` (keyless) is skipped.

Choosing a mode: `none` is fine for pools with multiple members where organic traffic detects outages and fails over. Use `active` when you need pre-emptive background probing to mark a dark backend unhealthy and recover it automatically without waiting for organic traffic.

---
