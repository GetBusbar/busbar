# In-flight failover

When a lane fails, Busbar reroutes the request to another pool member before the first byte, even on a streaming request, across protocol families. This page covers the first-byte boundary, the per-request failover budget, context-length failover, session affinity, and what happens when a pool is exhausted.

Cross-references: [Circuit breaker](/docs/circuit-breaker/) (how lanes trip) · [Pools](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/pools.md) (structure) · [Configuration](/docs/configuration/) (field reference).

This page is the **models plane's** failover. MCP and A2A failover pools live under their own plane section (`tools.pools.<name>`, `agents.pools.<name>`), not in the top-level `pools:` map, and those planes have their own answer when a target is tripped; see [MCP](https://github.com/GetBusbar/busbar-plane-mcp/blob/main/docs/mcp.md#failover-pools-toolspools) and [A2A](https://github.com/GetBusbar/busbar-plane-a2a/blob/main/docs/a2a.md#failover-pools-agentspools).

## The first-byte boundary

<svg viewBox="0 0 760 200" role="img" aria-label="A timeline split at the first byte reaching the client: before it, Busbar can transparently reroute connect errors, timeouts, 429s, and 5xxs, bounded by a per-request failover budget (max_hops 3 and timeout_secs 120s); after it, no failover is possible because the client already holds tokens." style="width:100%;height:auto;max-width:760px;font-family:ui-sans-serif,system-ui,sans-serif;">
  <rect x="0" y="0" width="760" height="200" fill="#111a2e"/>
  <!-- divider marker -->
  <text x="420" y="24" text-anchor="middle" fill="#e6edf7" font-size="12" font-weight="700">first byte reaches client</text>
  <line x1="420" y1="32" x2="420" y2="150" stroke="#94a3b8" stroke-width="1.5" stroke-dasharray="4 4"/>
  <!-- green (before) -->
  <rect x="56" y="46" width="360" height="72" rx="12" fill="#16210b" stroke="#a3e635" stroke-opacity="0.5" stroke-width="2"/>
  <text x="236" y="70" text-anchor="middle" fill="#bef264" font-size="15" font-weight="700">Failover window</text>
  <text x="236" y="89" text-anchor="middle" fill="#bef264" font-size="10.5">connect · timeout · 429 · 5xx  →  reroute</text>
  <text x="236" y="108" text-anchor="middle" fill="#bef264" font-size="9" fill-opacity="0.85">bounded: max_hops 3 · timeout_secs 120s</text>
  <!-- red (after) -->
  <rect x="424" y="46" width="280" height="72" rx="12" fill="#2a1416" stroke="#f87171" stroke-opacity="0.55" stroke-width="2"/>
  <text x="564" y="76" text-anchor="middle" fill="#fca5a5" font-size="15" font-weight="700">No failover</text>
  <text x="564" y="97" text-anchor="middle" fill="#fca5a5" font-size="10.5">client already holds tokens</text>
  <!-- captions -->
  <text x="236" y="138" text-anchor="middle" fill="#94a3b8" font-size="11">The bulk of real provider failures land here.</text>
  <text x="564" y="138" text-anchor="middle" fill="#94a3b8" font-size="11">Mid-stream death → SSE error; client retries.</text>
  <!-- time axis -->
  <line x1="56" y1="160" x2="700" y2="160" stroke="#94a3b8" stroke-width="1.5"/>
  <polygon points="700,155 712,160 700,165" fill="#94a3b8"/>
  <text x="56" y="178" text-anchor="start" fill="#94a3b8" font-size="10.5">request starts</text>
  <text x="712" y="178" text-anchor="end" fill="#94a3b8" font-size="10.5">time →</text>
</svg>

Failover is bounded by when the upstream starts streaming a response body to the client. Before the first upstream byte reaches the client, any transport or pre-response failure (connect error, timeout waiting for headers, transient upstream response) transparently fails over to another pool member. From the client's perspective, the request is still in flight.

**This pre-first-byte window covers the bulk of real provider failures**: connect errors and timeouts, `429` rate-limit responses, and `5xx` errors returned on the response headers all arrive *before* any body byte, so they fail over transparently. A failure only becomes unrecoverable once the upstream has already streamed a byte to the client and *then* dies mid-generation.

**Why mid-stream failover is impossible: for every gateway, not just Busbar.** A streaming response is a stateful continuation. Once a byte has been sent, you cannot un-send it: the client has already rendered those tokens. A replacement provider cannot *resume* the first provider's half-finished generation either, it would start a brand-new completion from the prompt, so splicing its fresh output onto the partial stream produces duplicated or contradictory text. The only alternatives are to resend the whole response (the client sees tokens twice) or abandon the partial, neither is transparent. This is a property of streaming itself, so no transparent gateway (LiteLLM and OpenRouter included) does mid-stream failover; it is physics, not a missing feature.

**After the first byte**: failover is impossible (per the reasoning above). The client already holds a partial response body. If the upstream then fails mid-stream:
- For SSE responses (OpenAI, Anthropic, Gemini, Cohere, Responses ingress): Busbar emits an SSE `error` event to the client and closes the connection. The lane records the failure, which may trip its breaker.
- For non-SSE responses: the body stream terminates.

In both cases the client must detect the incomplete response and retry. The breaker will have recorded the failure, so a subsequent retry to the same pool is likely to be routed to a different member.

The practical implication: for workloads where mid-stream failure recovery matters, keep responses short or use non-streaming calls where the full response is buffered before delivery. For long streaming responses, implement client-side retry with session affinity disabled on retry (or send the retry to a different pool).

## Failover budget and exclusions

Each request carries a per-request failover budget: a wall-clock deadline (`timeout_secs`) and a hop-count cap (`max_hops`), both configured per pool under `failover:`, plus an optional `exclusions` member blocklist. The field-by-field reference (types, defaults, and validation) lives in **[Configuration → `failover`](/docs/configuration/#failover)**; this page stays conceptual.

`exclusions` is a per-pool member blocklist. A model listed in `exclusions` is never selected through the pool: not as the initial pick and not as a failover destination. A request to the pool can never land on it. The model itself stays fully routable by its own name, because direct routing bypasses pools entirely: `"model": "last-resort-model"` on `/v1/chat/completions`, or `POST /last-resort-model/v1/messages`. That is the point of excluding rather than removing: the member keeps its `/stats` row (an expensive last resort a human or a specific job can still invoke deliberately), while the pool's automatic selection never spends on it. Each `exclusions` entry must name a member of this pool.

Already-tried lanes are accumulated in an `excluded` set across hops for the lifetime of the request. A lane that succeeded (2xx headers) but whose body then failed before the first byte is refunded its `max_requests` budget spend and is also excluded from further hops on that request.

## Catching hangs

Some providers fail by hanging: they accept the connection and never return response headers. During a pool walk, pre-header waits are bounded by the pool's remaining `failover.timeout_secs` budget (`before_head` in `crates/busbar-engine/src/exchange.rs`) and the global upstream request timeout (`limits.upstream_request_timeout_secs`). Once response headers begin flowing to the client, the pre-header timeout no longer cancels the attempt.

Note: although `attempt_timeout_ms` is accepted in member configuration for schema compatibility, per-model and per-member `attempt_timeout_ms` overrides are not currently enforced by the engine. Tune `failover.timeout_secs` on the pool (and `limits.upstream_request_timeout_secs`) to bound pre-header hangs. See the [configuration reference](https://getbusbar.com/docs/configuration/#per-attempt-timeouts-attempt_timeout_ms).

## Context-length failover

When a request is too large for a member (the provider returns a context-length error), Busbar does not penalize the lane: it was healthy; the request simply did not fit. The member that refused is left out of the rest of this request's walk, and the request goes to the next member. Core reads no size from the refusal, so it does not exclude other members by their declared `context_max`: every other member stays a candidate, and the refusal records nothing against any lane. A plane that knows what the request needs (a `W_NEEDS` capacity) makes the walk skip members that cannot meet it; how a plane declares a member's context ceiling is documented by that plane (see [context-length failover](configuration.md#context-length-failover)).

```yaml
pools:
  long-context:
    members:
      - model: claude-haiku
        context_max: 200000
      - model: gemini-2.5-flash
        context_max: 1048576
```

A member that also rejects the request as too long is treated the same way: a context-length failure with no breaker penalty, left out for the rest of this request.

Context-length failover is suppressed on 5xx responses, even if the body mentions a context-length-related code, to prevent a broken backend from dodging normal breaker penalties.

## Session affinity

Core's pool walk supports deterministic sticky member ordering (`order_sticky` in `crates/busbar-engine/src/pipeline.rs`): when a plane emits a non-empty `W_STICKY` key for the walk, Busbar hashes that key (FNV-1a) to select the starting member and rotates through the remaining members if the preferred member is unavailable (tripped, unhealthy, or budget-exhausted).

Note: header-based affinity configuration (`affinity.mode` and `affinity.header_name`, such as `x-session-id`) is not currently wired into core's config loader or request path. Core does not extract a session header on its own; sticky ordering runs only when the plane supplies `W_STICKY` (see **[Configuration → `affinity`](/docs/configuration/#affinity)**).

## Pool exhaustion

When all candidates are unavailable, tripped, excluded, or budget-exhausted, the pool is exhausted. The `on_exhausted` setting decides whether to fall back to another pool or reject:

```yaml
pools:
  primary:
    members:
      - model: fast-model
      - model: fallback-model
    on_exhausted: { fallback_set: overflow }   # try another pool

  overflow:
    members:
      - model: cheap-model
    on_exhausted: reject
```

Two exhaustion behaviors are supported in the current engine:

- **`reject`** (default): return `503` with `Retry-After`. When no member is eligible to attempt (all members are tripped, unhealthy, budget-exhausted, or excluded), Busbar returns `503` with `Retry-After: 1`. When at least one member was attempted and the walk ends in a `503`, `Retry-After` carries the last upstream `Retry-After` delta-seconds clamped to `1..=300` (defaulting to `1` when absent).
- **`{ fallback_set: <name> }`**: route to another named pool (upgraded configs using `fallback_pool` or `fallback` are also accepted). Loop-guarded at runtime: up to 5 pools are walked per request, and cycles back to a visited pool are stopped.

Note: `least_bad` dispatch and `{ queue: { max_ms: <ms> } }` bounded waiting are not implemented in the current engine. Configuring `least_bad` or `queue` is treated as having no fallback set and falls through to `reject`.

The full value reference lives in **[Configuration → `on_exhausted`](/docs/configuration/#on_exhausted)**.

A `503` from pool exhaustion sets `Retry-After` so clients and upstream proxies know how long to back off. The `/metrics` counter `busbar_requests_total{outcome="exhausted"}` tracks these. A rising exhausted rate combined with a falling `busbar_upstream_attempts_total` for the pool's lanes indicates breakers are tripping faster than they recover; check `busbar_breaker_trips_total` and `/stats` for individual lane state.

Multi-hop fallback chains (`primary → overflow → emergency`, up to 5 pools deep) work as long as they do not loop back to a visited pool. Runtime loops are caught by the loop guard and result in a `503`.

---
