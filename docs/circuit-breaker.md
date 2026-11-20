# Circuit breaker

Busbar attributes every upstream failure to a cause, benches only the target at fault, and recovers it automatically with a single-flight probe. This page covers the breaker's scope, how failures are classified, the state machine, trip conditions, cooldown, and configuration.

The breaker runs on **all three planes**: a pool member on the LLM plane, an MCP tool server, an A2A agent. Most of this page is written in the LLM plane's vocabulary (pools, lanes and cells) because that is where member selection lives; [the breaker on the MCP and A2A planes](#the-breaker-on-the-mcp-and-a2a-planes) covers what is the same (everything about health and reroute-before-first-byte) and what is deliberately different (an accepted A2A task is pinned to its member — failover there is an admission-time choice, never a migration).

Cross-references: [Pools](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/pools.md) (structure) · [In-flight failover](/docs/failover/) (what happens when a lane trips) · [Configuration](/docs/configuration/) (field reference) · [MCP](https://github.com/GetBusbar/busbar-plane-mcp/blob/main/docs/mcp.md) and [A2A](https://github.com/GetBusbar/busbar-plane-a2a/blob/main/docs/a2a.md) (the two other planes this breaker runs on, and what each returns when a target is tripped).

## Concepts: pools, lanes, and cells

> New to pools? The [**Pools**](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/pools.md) guide covers what a pool is, how member selection works, the full config reference, and copy-paste recipes. This section is the short version, focused on how the three terms map to the circuit breaker below.

Three terms underpin everything else.

**Lane**: one model on one provider. A lane has a concurrency semaphore (`max_concurrent`), an optional lifetime budget (`max_requests`), and health state. A lane is declared with a `models:` entry and backed by exactly one provider.

**Pool**: a named, weighted set of member lanes. Pools are optional; you can route to a model directly. A request routed to a pool is dispatched to one member at a time, with automatic failover if the chosen member is unhealthy or fails.

**Breaker cell**: the circuit-breaker state (Closed / Open / HalfOpen, failure streak, cooldown, error window) for a specific (pool, lane) pair. A lane that is a member of three pools carries three independent breaker cells. One pool's failures cannot trip the same lane in another pool.

The split matters for operator decisions:

| Concern | Scope | Implication |
|---|---|---|
| Concurrency cap (`max_concurrent`) | Lane-global | Aggregated across every pool the lane belongs to. |
| Lifetime budget (`max_requests`) | Lane-global | A budget-exhausted lane is unusable everywhere. |
| Breaker FSM (Open/Closed/HalfOpen) | Per (pool, lane) | A tripped lane in pool A remains eligible in pool B. |
| SWRR weight tracking | Per pool | Each pool does its own smooth weighted round-robin. |

Direct routes (`POST /<model>/v1/messages`) and the ad-hoc route (`POST /<provider>/<model>/v1/messages`) use a special lane-default breaker cell (pool name `""`), shared only among direct callers and `/stats`. An active health probe that succeeds clears the breaker in **all** cells for that lane simultaneously.

---

## What is per-pool vs lane-global

As described above, the breaker FSM: state, streak, cooldown, error window, is stored per (pool, lane) in a `BreakerCell`. A lane can be Open in one pool and Closed in another simultaneously.

What is **not** per-pool: the lane's concurrency semaphore and its lifetime budget. Those govern the shared upstream service and apply across all pools the lane belongs to.

## Disposition pipeline: how failures are classified

Before the breaker records anything, every upstream outcome runs through a two-stage classification pipeline.

**Stage 1: protocol normalization.** The per-protocol reader extracts a raw error signal: HTTP status, provider JSON error code (if any), and a `Retry-After` value (if the upstream sent one).

**Stage 2: `classify` → Disposition.** The raw signal is mapped to one of these outcomes, using the lane's configured `error_map` (provider JSON codes → disposition) first, then HTTP-status fallback:

| Disposition | What triggers it | What the breaker does |
|---|---|---|
| `TransientUpstream` | 5xx, 429, 408, 529, network error, timeout | Records a failure; drives trip evaluation. |
| `HardDown` | 401, 403 (auth/billing); JSON codes mapped to `auth` or `billing` | Trips the lane immediately, regardless of window/streak, with a sticky cooldown (default 30 minutes, `limits.hard_down_cooldown_secs`). |
| `ClientFault` | 4xx other than 401/403/408/429 | Relayed verbatim; lane records nothing (the request was bad, not the upstream). |
| `ContextLength` | Provider signals context-length exceeded. The built-in code detection applies on 400/413 only; an operator `error_map` mapping to `context_length` applies on any non-5xx status | No lane penalty; request fails over to a larger-context member (see [context-length failover](/docs/failover/#context-length-failover)). |

One important guard: a `context_length` mapping in `error_map` is **suppressed on any 5xx**, so a provider returning 500 with a body that mentions `context_length` is still classified as `TransientUpstream`. This prevents a misconfigured or adversarial backend from masking an outage as a context-limit.

## Breaker state machine

<svg viewBox="0 -76 720 416" role="img" aria-label="Breaker state machine: Closed trips to Open when the trip condition is met; Open moves to HalfOpen when the cooldown expires; HalfOpen returns to Closed if the recovery probe succeeds, or back to Open with an escalated cooldown if the probe fails. Two extra paths: a Closed self-loop where a sub-threshold failure arms a brief skip but leaves the cell Closed; and a direct hard-down entry that drives an auth or billing fault straight to Open immediately with a sticky cooldown (30 minutes by default), bypassing the trip condition." style="width:100%;height:auto;max-width:720px;font-family:ui-sans-serif,system-ui,sans-serif;">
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
  <rect x="0" y="-76" width="720" height="416" fill="#111a2e"/>
  <!-- nodes -->
  <rect x="48" y="48" width="180" height="64" rx="12" fill="#16210b" stroke="#a3e635" stroke-opacity="0.5" stroke-width="2"/>
  <text x="138" y="80" text-anchor="middle" fill="#bef264" font-size="16" font-weight="700">Closed</text>
  <text x="138" y="99" text-anchor="middle" fill="#bef264" font-size="11">healthy, serving</text>
  <rect x="492" y="48" width="180" height="64" rx="12" fill="#2a1416" stroke="#f87171" stroke-opacity="0.55" stroke-width="2"/>
  <text x="582" y="80" text-anchor="middle" fill="#fca5a5" font-size="16" font-weight="700">Open</text>
  <text x="582" y="99" text-anchor="middle" fill="#fca5a5" font-size="11">tripped, skipped</text>
  <rect x="270" y="236" width="180" height="64" rx="12" fill="#2a2410" stroke="#fbbf24" stroke-opacity="0.55" stroke-width="2"/>
  <text x="360" y="268" text-anchor="middle" fill="#fcd34d" font-size="16" font-weight="700">HalfOpen</text>
  <text x="360" y="287" text-anchor="middle" fill="#fcd34d" font-size="11">one probe admitted</text>
  <!-- Closed -> Open -->
  <line x1="228" y1="80" x2="486" y2="80" stroke="#94a3b8" stroke-width="2" marker-end="url(#brk-arw)"/>
  <text paint-order="stroke" stroke="#111a2e" stroke-width="5" stroke-linejoin="round" x="357" y="70" text-anchor="middle" fill="#e6edf7" font-size="12" font-weight="600">trip condition met</text>
  <!-- Open -> HalfOpen -->
  <path d="M540,112 Q470,160 452,236" fill="none" stroke="#94a3b8" stroke-width="2" marker-end="url(#brk-arw)"/>
  <text paint-order="stroke" stroke="#111a2e" stroke-width="5" stroke-linejoin="round" x="470" y="176" text-anchor="middle" fill="#e6edf7" font-size="12" font-weight="600">cooldown expires</text>
  <!-- HalfOpen -> Closed -->
  <path d="M270,258 Q168,202 150,116" fill="none" stroke="#a3e635" stroke-width="2" marker-end="url(#brk-ok)"/>
  <text paint-order="stroke" stroke="#111a2e" stroke-width="5" stroke-linejoin="round" x="176" y="182" text-anchor="middle" fill="#bef264" font-size="12" font-weight="600">probe succeeds</text>
  <!-- HalfOpen -> Open (fail) -->
  <path d="M452,272 Q642,236 582,116" fill="none" stroke="#f87171" stroke-width="2" stroke-dasharray="5 4" marker-end="url(#brk-fail)"/>
  <text paint-order="stroke" stroke="#111a2e" stroke-width="5" stroke-linejoin="round" x="632" y="204" text-anchor="middle" fill="#fca5a5" font-size="12" font-weight="600">probe fails</text>
  <text paint-order="stroke" stroke="#111a2e" stroke-width="5" stroke-linejoin="round" x="632" y="220" text-anchor="middle" fill="#fca5a5" font-size="11">(escalated cooldown)</text>
  <!-- Closed self-loop: a sub-threshold failure arms a brief skip but stays Closed -->
  <path d="M118,48 C106,6 96,-14 138,-14 C180,-14 172,6 158,48" fill="none" stroke="#94a3b8" stroke-width="2" marker-end="url(#brk-arw)"/>
  <text paint-order="stroke" stroke="#111a2e" stroke-width="5" stroke-linejoin="round" x="138" y="-52" text-anchor="middle" fill="#94a3b8" font-size="11" font-weight="600">sub-threshold failure</text>
  <text paint-order="stroke" stroke="#111a2e" stroke-width="5" stroke-linejoin="round" x="138" y="-37" text-anchor="middle" fill="#94a3b8" font-size="11">brief skip, stays Closed</text>
  <!-- Hard-down direct entry into Open: auth/billing trips immediately, bypassing the trip condition -->
  <path d="M582,-14 L582,44" fill="none" stroke="#f87171" stroke-width="2" stroke-dasharray="5 4" marker-end="url(#brk-fail)"/>
  <text paint-order="stroke" stroke="#111a2e" stroke-width="5" stroke-linejoin="round" x="582" y="-52" text-anchor="middle" fill="#fca5a5" font-size="11" font-weight="600">hard-down (auth/billing)</text>
  <text paint-order="stroke" stroke="#111a2e" stroke-width="5" stroke-linejoin="round" x="582" y="-37" text-anchor="middle" fill="#fca5a5" font-size="11">immediate, 30-min sticky</text>
</svg>

**Closed**: the lane is healthy and receives traffic. Failures are recorded against the window/streak. A single failure that does not meet the trip condition arms a brief cooldown on the cell (the lane is temporarily deprioritized) but the breaker stays Closed.

**Open**: the lane is tripped and skipped during member selection until its cooldown expires. Requests to this pool during this period are either failed over to another member or handled by the pool's `on_exhausted` policy.

**HalfOpen**: when the cooldown expires, the next selection attempt transitions the cell to HalfOpen via a compare-and-swap. Exactly one request is admitted as the recovery probe (single-flight: no thundering herd). `/healthz`, `/stats`, and SWRR selection reads are side-effect-free: they never consume the probe slot. If the probe succeeds, the lane recovers to Closed (streak and error window cleared). If it fails, the lane returns to Open with an escalated cooldown.

## Trip conditions

Configure per pool with `breaker.trip`:

**`error_rate`** (default): trips when the fraction of failures in the sliding `window_secs` reaches `threshold`, provided at least `min_requests` outcomes have accrued. Both numerator (errors) and denominator (total) come from the same window, so a burst of successes after a burst of failures can bring the rate below threshold before the window expires.

```yaml
breaker:
  trip:
    mode: error_rate
    window_secs: 30
    threshold: 0.5      # trip at 50% error rate
    min_requests: 5     # never trip on fewer than 5 in-window outcomes
```

**`consecutive`**: trips after `consecutive_n` consecutive failures, regardless of interspersed successes in the wider window. More aggressive; a good choice for a pool whose members are either fully up or fully down (batch APIs, fine-tuned models with narrow failure modes).

```yaml
breaker:
  trip:
    mode: consecutive
    consecutive_n: 3
```

Choose `error_rate` when you want the breaker to absorb a few errors without tripping (normal flakiness tolerance). Choose `consecutive` when a single sustained failure streak indicates the backend is down and you want fast failover with no "maybe it'll recover" window.

## Cooldown and backoff

Cooldown grows exponentially with the consecutive failure streak:

```
target   = min(base_cooldown_secs × 2^streak, max_cooldown_secs)
cooldown = clamp(target ± 10% jitter, max(target / 2, 1s), max_cooldown_secs)
```

Jitter is seeded by a hash of the current time, the cell's memory address, and the streak: so simultaneously tripped lanes desynchronize their recovery probes rather than flooding a recovering backend together.

The jitter band itself is floored at 1 second, so simultaneously tripped lanes always spread their recovery probes rather than collapsing onto the same instant. The cooldown value otherwise follows the formula above (with the default `base_cooldown_secs` of 15, the first cooldown is never near zero).

A server `Retry-After` header is honored as a **floor**. If the upstream says to wait 90 seconds but your `max_cooldown_secs` is 60, the lane stays Open for 90 seconds. The floor is capped at `limits.max_honored_retry_after_secs` (default 86400, 24 hours) so a malformed or hostile header cannot bench a lane indefinitely.

There is no configuration knob to disable `Retry-After` honoring; only its cap is configurable.

Default cooldowns (no `breaker:` block, or block present with fields omitted): `base_cooldown_secs: 15`, `max_cooldown_secs: 120`.

## Hard-down vs transient

**Transient** faults (5xx / timeout / rate-limit / overload / network) contribute to the trip window/streak. If the trip condition is met, the lane opens with an exponential cooldown. It will self-recover via the HalfOpen probe.

**Hard-down** faults (auth or billing, either by HTTP status 401/403 or by a matching `error_map` entry) trip the lane immediately: bypassing the window/streak entirely, with a **sticky cooldown** (default 30 minutes, 1800 s; set `limits.hard_down_cooldown_secs` to change it). The distinction in behavior:

- An `auth` hard-down surfaces an auth error to the caller. If the caller presented their own key (passthrough), the upstream `401`/`403` is relayed verbatim; when Busbar's configured key is wrong, the caller instead gets a normalized ingress-native auth error (the status is remapped to the ingress protocol and the upstream body is suppressed). The lane is benched in this pool's cell.
- A `billing` hard-down fails the request over to another pool member (or exhausts the pool). The error is not relayed: the caller sees a failover, not a billing error.

A hard-down lane is still recoverable: a successful active health probe (or the organic half-open probe on cooldown expiry) brings it back automatically, no restart needed. Hard-down deliberately does **not** set the permanent `dead` flag (that would block recovery).

After an auth or billing hard-down, `/stats` shows the lane with `usable: false`, a non-zero `cooldown_remaining_s`, and a `dead_reason` describing the fault (an `auth rejected …` or `billing / insufficient balance` message) rather than `dead: true`. Fix the credential behind the provider's `api_key` reference for an auth fault or fund the account for a billing fault, and Busbar recovers on the next successful probe.

## Circuit breaker configuration

The breaker is configured per pool with a `breaker:` block: a trip condition (`trip.mode`
`error_rate` or `consecutive`, with its threshold/window/streak knobs) and the cooldown bounds
(`base_cooldown_secs`, `max_cooldown_secs`) that shape the exponential backoff described above.
Every field is optional; omitting the block is equivalent to accepting all defaults, and there is
no inheritance between pools. Each pool's breaker is independent.

The field-by-field reference (every `breaker` key with its type, default, and validation rule)
lives in one place: **[Configuration → `breaker`](/docs/configuration/#breaker)**. This guide stays
conceptual so the two never drift.

---

## The breaker on the MCP and A2A planes

An upstream that is hard down does not only fail. It fails **slowly**. Without a breaker, every call to a tool server whose auth was revoked or whose billing lapsed pays the full request timeout before it can fail: latency burned on a known-dead upstream, a concurrency slot held while it burns, retries piling onto a server that is already struggling, and no operator signal that anything is wrong. The operator finds out from a user complaint.

So the breaker is not an LLM-plane feature that MCP and A2A borrow. It is keyed on the **target** a request is about to reach, and a target is whatever the plane addresses: a `(pool, lane)` cell on the LLM plane, one registered tool server on MCP, one registered agent on A2A.

**Read the state of this honestly before you configure anything.** As of this revision the breaker's **trip and fast-fail** are live on the MCP client leg (both transports) and on the A2A relay (all three bindings): every registered tool server and agent has its own cell on the one core breaker, a failing target trips it on the same thresholds the LLM plane uses, a tripped target refuses in milliseconds — MCP answers `503` + `Retry-After` + a JSON-RPC error (never an `isError` tool result: the call never happened), A2A answers the submission `rejected` with a task id to poll — and recovery is the same single-flight half-open probe. And as of this revision the **failover half is live too**: the `pools:` failover pools below (their kind inferred from their `tools:`/`agents:` members) are consulted at dispatch through the one selection loop (the failover walk), so a tools/call to a pooled server whose primary is tripped — or cannot even be connected to — is rerouted to its verified twin before the first byte, and a fresh A2A submission to a pooled agent is walked the same way at admission. What stays deliberately narrower than the LLM plane is stated in the safety rules below: after a dispatch has gone out only operator-listed `repeatable:` operations move, and an accepted A2A task is pinned to the member that accepted it. The LLM plane, and everything above this section, is unchanged and has been live for every release since the breaker landed.

**A failure that did not trip the cell does not bench it, and on these planes that is a difference from the LLM plane rather than an omission.** The `TransientUpstream` rule is stated as one sentence with two halves — drive trip evaluation *and* re-arm an exponential cooldown; **fail over** to the next candidate. On an LLM pool the cooldown is the *deprioritisation* half: it says "prefer a sibling for a while", and the failover half is what keeps the caller served while it lasts. These planes now ship both halves, but the failover half only reaches a target an operator put in a `pools:` failover pool, and the **unpooled single registration is the canonical case** — so on a degenerate single-member cell the same cooldown would mean "refuse **every** caller of this server for the next 15–120 seconds", handed out after **one** transient blip, on a cell whose own trip predicate had just declined to trip, and rendered to the caller as `-32030` … *"open after repeated failures"*. So the MCP and A2A cells refuse on a **trip** and nothing less: the published predicate, `error_rate >= 0.5` over at least `min_requests` outcomes in the 30-second window. An upstream's own `Retry-After` is still honoured, for as long as the upstream asked for — that is the upstream's backpressure, not Busbar inventing an outage. On the LLM plane, where the walk always has somewhere else to go, the sub-threshold cooldown is unchanged. The plane states this posture itself (its describe fact `FB_TRIP_ONLY`; core names no plane), and it holds for every cell of that plane's seat. A **pooled** MCP or A2A cell inherits the plane setting rather than the LLM one — this is a per-breaker choice, not a per-cell one — so the walk selects past a pooled member only once that member's own cell has actually **tripped**, never on a sub-threshold bench. An **unpooled** registration has no verified twin to select, so a trip there is a refusal rather than a movement: "reroute" on these planes means *the walk chose a different member of a pool you declared*, and it never means Busbar found somewhere else to send a call on its own.

### What is identical

The Closed → Open → HalfOpen state machine, the two-stage disposition pipeline that decides whether an outcome was the upstream's fault or the caller's, the `error_rate` and `consecutive` trip modes, exponential cooldown with jitter, `Retry-After` honoured as a floor, hard-down's sticky cooldown, and single-flight half-open recovery. There is **one** breaker in the engine, keyed by `(pool, lane)`, and a tool server or an agent is a lane in a pool like any other. No second state machine was written for these planes and none should be.

**There is one place to configure a breaker, and it is the pool's own `breaker:` block** (`pools.<pool>.breaker:`, or `<section>.pools.<pool>.breaker:` for a `tools:` or `agents:` pool). There is no `breaker:` key on a `tools:` or `agents:` registration: an earlier version of this page and of the configuration reference said there was, and that was wrong. `tools:` and `agents:` use `deny_unknown_fields`, so a config written against that older text does not start Busbar; it fails at boot naming the key. A pool of `tools:` or `agents:` entries takes the same `breaker:` block an LLM pool does — the same keys, the same defaults when it is absent, and the same boot-time refusals, in the same words — and it governs that pool's cells. An unpooled registration runs on the built-in defaults. The two process-wide limits, `limits.hard_down_cooldown_secs` and `limits.max_honored_retry_after_secs`, apply to every plane's cells, and a config apply that changes them reaches these cells when the new configuration goes live.

### Failover on MCP and A2A: the same server, deployed twice

An earlier draft of this page said there was no failover on these planes, and gave a reason: a tool is namespaced to the server that exports it, so there is no second server to send the call to. That reason was about **two different vendors' servers**, and for that case it still holds. It was never true of the case operators actually run.

**Nobody runs one instance of anything important.** One MCP server image in two regions, a hosted instance beside a self-hosted twin, one agent registered twice against the same card — that is the normal shape, and busbar's inability to be told about it was busbar's absence, not the protocol's.

So these failover pools exist, they are **opt-in**, and declaring none is exactly today's behaviour. They live in the one neutral top-level `pools:` map — the same section the LLM plane uses — and each pool's kind is **inferred from its members**:

```yaml
tools:
  search-eu: { url: https://eu.search.example/mcp, pin: { mechanism: cert_spki, key: "…" } }
  search-us: { url: https://us.search.example/mcp, pin: { mechanism: cert_spki, key: "…" } }

pools:
  search:                               # kind = MCP, inferred from its `tools:` members
    members: [search-eu, search-us]     # ORDERED; the first is the primary
    repeatable: [search_code]           # operations safe to perform TWICE. Default: none.

  planner:                              # kind = A2A, inferred from its `agents:` members
    members: [planner-eu, planner-us]
```

They are one grammar, in core, over every registry — the same `pools:` the LLM plane uses, so an operator learns the concept once. A pool may not straddle two planes: because a pool's kind is inferred from its members, every member must be the same kind, and a member naming an `agents:` entry alongside `tools:` members refuses boot naming the section the entry really lives in.

#### Interchangeability is CHECKED, not claimed

This is the part that makes it safe. Naming two servers in a pool is **not** what makes them interchangeable. busbar compares the fingerprints it already computes — the approved tool schema digest on MCP, the approved canonical card fingerprint on A2A — and moves a request between two candidates only when those pins **agree**.

- Same image in two regions ⇒ same schemas, same descriptions, **same fingerprint** ⇒ interchangeable, provably.
- Two different vendors' `search` tools ⇒ different fingerprints ⇒ **refused**, with both digests named.
- A registration with nothing approved yet ⇒ never matches, not even another unapproved one. Two unknowns are not one fact.

The operator is asserting only *"these names are the same deployment"*, and that claim is verified before a single request moves. Failing over between genuinely different tools could hand a model a tool carrying different instructions, which is a confused deputy; it is refused rather than defaulted.

#### A REROUTE IS NOT A RETRY, and the difference is the safety rule

| movement | has anything been sent? | default |
|---|---|---|
| the primary's breaker is Open — **reroute** | no | **allowed** |
| the call went out and failed — **retry** | yes | **refused** |

When the breaker is Open the request never left busbar, so sending it to an equivalent deployment duplicates nothing. That is the case an agent never learns about, and it is on by default.

Once a call **has** gone out, moving it is a genuine repeat of work an upstream may already have done — and two deployments of the same image makes that worse, not better, because both are wired to the same downstream. `send_email` is not retried. `charge_card` is not retried. Only an operation the operator has written into `repeatable:` is, and there is deliberately no `repeatable: all` and no switch that turns the rule off wholesale.

The two rules compose, and the composition is the whole safety story: **repeat a call only when the pins match AND the operation is safe to repeat.**

#### What the breaker buys when there is nowhere to go

For a single registration with no pool, unchanged: **failing fast instead of failing slowly**, and an operator-visible reason why.

> **Landed state (1.6.0):** the selection seam runs on the one breaker admission the LLM plane uses, and both planes consult it: the MCP dispatch path walks the candidate set of a `tools:`-membered `pools:` entry before every leg, and the A2A ingress walks an `agents:`-membered one at submission admission. A configured pool is validated at boot AND consulted at dispatch. Three boundedness rules an operator can hit: a failover pool needs at least **two** members (a one-member pool has nowhere to go and is a typo, not a configuration), a pool holds at most **8** members (the breaker's per-member lane table is fixed at process start), and a pool's name may not collide with a registration id on its own plane (they share the breaker keyspace); all three refuse at boot, naming the reason.

### What a tripped target returns: MCP

This is the 1.6.0 caller contract for a tripped tool server. The trip and the fast refusal are in force. The plane's rendering of the structured body below (the `-32030` code and its `data`, including `retry_after_ms`) is not yet asserted by a served test, so treat the body shape as the contract and check the plane's release notes for the version that renders it.

A tripped tool server answers HTTP **`503`** with a **`Retry-After`** header populated from the cell's own remaining cooldown: an exact number rather than a guess, the same shape budget rejection already uses with `429`. The body is a **JSON-RPC error** with code **`-32030`**, in Busbar's implementation-defined band (JSON-RPC 2.0 §5.1 reserves `-32000`..`-32099` for exactly this), carrying structured `data`:

```json
{ "reason": "upstream_unavailable", "server": "acme", "retry_after_ms": 12000 }
```

The breaker is consulted before any socket, immediately after the authorization gate and before the dispatch loop, and the task-creating path consults it at the same position and *before* the task row is minted. [MCP](https://github.com/GetBusbar/busbar-plane-mcp/blob/main/docs/mcp.md#what-a-tripped-upstream-returns) carries the full response.

**It is an error, never a tool result with `isError: true`.** MCP's `isError` means *the tool ran and it failed*. A tripped breaker means *the call never happened*. Returning the second as the first tells the calling model that a tool executed and reported a failure. The model then reasons from a lie, and may report that false result onward as fact. The reserved JSON-RPC codes are each wrong for a specific reason: `-32603` internal error blames Busbar, `-32601` method-not-found says the tool does not exist when it does, and `-32602` invalid-params blames the caller.

### What a tripped target returns: A2A

The same status applies: this is the 1.6.0 caller contract on all three bindings. The trip and the fast refusal are in force; the plane's rendering of the `rejected` task with its task id is not yet asserted by a served test.

A2A has what MCP lacks: task state is first class. A fresh submission to a tripped agent yields the task state **`rejected`**, not `failed`, returned **with a task id**, alongside `503` and the same exact `Retry-After`. A verb naming an *existing* task is different: the task lives at exactly one backend and a tripped backend must not end it, so the verb gets the refusal and the row keeps its last-known state. [A2A](https://github.com/GetBusbar/busbar-plane-a2a/blob/main/docs/a2a.md#what-a-tripped-agent-returns) carries the full response.

The two states are different claims and the spec gives us both. `failed` means we tried and it broke. `rejected` means **we did not accept this work**, which is literally what a breaker refusing to start a call has done. The caller still gets a task id to poll and correlate, so it loses nothing, and **the calling agent decides whether and when to retry.** Busbar does not invent a retry schedule on another agent's behalf.

### What the operator sees

On all three planes a trip is an operator-facing signal that names the target and the cause the disposition pipeline attributed, and on MCP and A2A the caller is told too, in that plane's own vocabulary — the two sections above. A trip logs a warning naming the target's plane-qualified cell key, so a hard-down tool server costs milliseconds rather than a queue of slow calls whose first report comes from a user.

Where the target is a member of a pool the operator declared, the refusal above is not what the caller gets: the walk selects the next verified member of that same pool and the call is served. A refusal is what remains when there is no such pool, or when every member of it is tripped.

---

## Active health probing

By default, Busbar learns a lane is healthy or sick entirely from real traffic outcomes (passive health). Active probing adds a background task, configured per provider under `health:`, that sends periodic probe requests to check lanes independently of organic traffic. There are three modes:

- **`none`** (default): no probing; pure passive health from organic traffic.
- **`dead`**: re-probe only tripped or hard-down lanes, to recover a lane promptly once a backend restores without paying to probe healthy ones.
- **`active`**: probe every lane, including healthy ones, so a silently-dark backend is tripped out before organic traffic hits it. Sends a tiny billable one-token request per interval.

The field reference (`mode`, `interval_secs`, `timeout_secs`, their defaults and the 1-second floors) lives in **[Configuration → Health probing](/docs/configuration/#health-probing)**.

Probe behavior:

- A 2xx probe recovers a tripped lane to Closed and clears all per-pool breaker cells for that lane. It bumps the lane's `ok` stat counter exactly once.
- A failed probe records a failure against the per-pool breaker configuration (using the same disposition pipeline as organic traffic). This can trip a healthy-but-sick lane in `active` mode.
- A lane with no configured key is skipped (probing it would only produce 401s and thrash the breaker).

Choosing a mode: `none` is fine for pools with multiple members, one member going down will be detected on the first organic hit and failed over. Use `dead` when you care about prompt recovery without paying for constant probes. Use `active` when you operate a pool with few members and need pre-emptive trip-out of a dark backend.

---
