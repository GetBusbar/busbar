# In-flight failover

When a lane fails, Busbar reroutes the request to another pool member before the first byte, even on a streaming request, across protocol families. This page covers the first-byte boundary, the per-request failover budget, context-length failover, session affinity, and what happens when a pool is exhausted.

Cross-references: [Circuit breaker](/docs/circuit-breaker/) (how lanes trip) · [Pools](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/pools.md) (structure) · [Configuration](/docs/configuration/) (field reference).

This page is the **models plane's** failover. MCP and A2A failover pools live under their own plane section (`tools.pools.<name>`, `agents.pools.<name>`), not in the top-level `pools:` map, and those planes have their own answer when a target is tripped; see [MCP](https://github.com/GetBusbar/busbar-plane-mcp/blob/main/docs/mcp.md#failover-pools-toolspools) and [A2A](https://github.com/GetBusbar/busbar-plane-a2a/blob/main/docs/a2a.md#failover-pools-agentspools).

## The first-byte boundary

<svg viewBox="0 0 760 200" role="img" aria-label="A timeline split at the failover safety boundary: Busbar transparently reroutes pre-write connect/TLS failures and explicit pre-execution refusals (429, 503, 529, auth/billing/context-length), bounded by a per-request failover budget (max_hops 3, timeout_secs); indeterminate post-write drops, resets, head timeouts, redirects, generic 500s, and mid-stream failures do not silently replay." style="width:100%;height:auto;max-width:760px;font-family:ui-sans-serif,system-ui,sans-serif;">
  <rect x="0" y="0" width="760" height="200" fill="#111a2e"/>
  <!-- divider marker -->
  <text x="420" y="24" text-anchor="middle" fill="#e6edf7" font-size="12" font-weight="700">delivery committed / first byte</text>
  <line x1="420" y1="32" x2="420" y2="150" stroke="#94a3b8" stroke-width="1.5" stroke-dasharray="4 4"/>
  <!-- green (before) -->
  <rect x="56" y="46" width="360" height="72" rx="12" fill="#16210b" stroke="#a3e635" stroke-opacity="0.5" stroke-width="2"/>
  <text x="236" y="70" text-anchor="middle" fill="#bef264" font-size="15" font-weight="700">Safe failover window</text>
  <text x="236" y="89" text-anchor="middle" fill="#bef264" font-size="10.5">connect/TLS · 429 · 503 · 529  →  reroute</text>
  <text x="236" y="108" text-anchor="middle" fill="#bef264" font-size="9" fill-opacity="0.85">bounded: max_hops 3 · timeout_secs 120s (RFC 9110 §9.2.2)</text>
  <!-- red (after) -->
  <rect x="424" y="46" width="280" height="72" rx="12" fill="#2a1416" stroke="#f87171" stroke-opacity="0.55" stroke-width="2"/>
  <text x="564" y="76" text-anchor="middle" fill="#fca5a5" font-size="15" font-weight="700">No silent replay</text>
  <text x="564" y="97" text-anchor="middle" fill="#fca5a5" font-size="10.5">post-write drop/timeout · 3xx · 500 · mid-stream</text>
  <!-- captions -->
  <text x="236" y="138" text-anchor="middle" fill="#94a3b8" font-size="11">Confirmed non-execution fails over cleanly.</text>
  <text x="564" y="138" text-anchor="middle" fill="#94a3b8" font-size="11">Returns 502/504 or SSE error; client decides retry.</text>
  <!-- time axis -->
  <line x1="56" y1="160" x2="700" y2="160" stroke="#94a3b8" stroke-width="1.5"/>
  <polygon points="700,155 712,160 700,165" fill="#94a3b8"/>
  <text x="56" y="178" text-anchor="start" fill="#94a3b8" font-size="10.5">request starts</text>
  <text x="712" y="178" text-anchor="end" fill="#94a3b8" font-size="10.5">time →</text>
</svg>

Failover follows **RFC 9110 §9.2.2** safe-replay semantics as well as the first-byte boundary. Busbar fails over to another pool member only when non-execution is confirmed and no response byte has reached the client:

- **Safe to fail over:** open circuit breaker, pre-write connect/DNS/TLS failures (no request bytes written to the upstream), and explicit pre-execution provider refusals (`429` rate limit, `503` service unavailable, `529` overloaded, and auth/billing/context-length refusals).
- **Never silently replayed:** indeterminate post-write transport failures (EOF, TCP reset, write error, or response-head timeout after request bytes were written), redirects (`3xx`, refused without following or replaying), generic `500` server errors whose execution state is unknown, and mid-stream failures after the client has begun receiving bytes. In those cases Busbar records the breaker failure and stops the walk: core returns `502` (or `504` on response-head timeout) when the transport failed, the upstream redirected, or a non-saving plane rejected the `500`, while a plane that retains or renders the `500` replays the upstream `500` to the caller (and streaming responses emit an in-band SSE error).

**Why mid-stream failover is impossible: for every gateway, not just Busbar.** A streaming response is a stateful continuation. Once a byte has been sent, you cannot un-send it: the client has already rendered those tokens. A replacement provider cannot *resume* the first provider's half-finished generation either, it would start a brand-new completion from the prompt, so splicing its fresh output onto the partial stream produces duplicated or contradictory text. The only alternatives are to resend the whole response (the client sees tokens twice) or abandon the partial, neither is transparent. This is a property of streaming itself, so no transparent gateway (LiteLLM and OpenRouter included) does mid-stream failover; it is physics, not a missing feature.

**After the first byte**: failover is impossible (per the reasoning above). The client already holds a partial response body. If the upstream then fails mid-stream:
- For SSE responses (OpenAI, Anthropic, Gemini, Cohere, Responses ingress): Busbar emits an SSE `error` event to the client and closes the connection. The lane records the failure, which may trip its breaker.
- For non-SSE responses: the body stream terminates.

In both cases the client must detect the incomplete response and retry. The breaker will have recorded the failure, so a subsequent retry to the same pool is likely to be routed to a different member.

The practical implication: for workloads where mid-stream failure recovery matters, keep responses short or use non-streaming calls where the full response is buffered before delivery. For long streaming responses, implement client-side retry with session affinity disabled on retry (or send the retry to a different pool).

## Failover budget and exclusions

Each request carries a per-request failover budget: a wall-clock deadline (`timeout_secs`) and a hop-count cap (`max_hops`), both configured per pool under `failover:`, plus an optional `exclusions` member blocklist and optional `hedge:` request-hedging policy. The field-by-field reference (types, defaults, and validation) lives in **[Configuration -> `failover`](/docs/configuration/#failover)**; this page stays conceptual.

When `failover.hedge` is configured on a pool, Busbar dispatches up to `max_extra` parallel attempts (after `after_ms` or immediately on a configured `retry_on_status`), returns the first non-retryable response head, and cancels the remaining legs. Hedging is an explicit opt-in that duplicates requests -- including `POST` requests whose body fits within `max_body_bytes` -- so enable it only where duplicate upstream calls are acceptable. Extra hedged legs still acquire lane concurrency (`max_concurrent`) and budget (`max_requests`) slots, and half-open breaker probes are never hedged.

`exclusions` is a per-pool member blocklist. A model listed in `exclusions` is never selected through the pool: not as the initial pick and not as a failover destination. A request to the pool can never land on it. The model itself stays fully routable by its own name, because direct routing bypasses pools entirely (a model under `pools.upstream_credentials: passthrough` still takes the caller's own key then, never Busbar's): `"model": "last-resort-model"` on `/v1/chat/completions`, or `POST /last-resort-model/v1/messages`. That is the point of excluding rather than removing: the member keeps its `/stats` row (an expensive last resort a human or a specific job can still invoke deliberately), while the pool's automatic selection never spends on it. Each `exclusions` entry must name a member of this pool.

Already-tried lanes are accumulated in an `excluded` set across hops for the lifetime of the request. A lane that succeeded (2xx headers) but whose body then failed before the first byte is refunded its `max_requests` budget spend and is also excluded from further hops on that request.

## Catching hangs

Some providers fail by hanging: they accept the connection and never return response headers. Four deadlines guard this window:

- **Connect & TLS handshake (10 s):** fixed per-attempt dial/handshake deadline (`dial_judged`). Expires before any request byte is written, so Busbar penalizes the lane and fails over immediately.
- **Per-attempt timeout (`attempt_timeout_ms`, optional):** operator opt-in cap (in milliseconds, >= 1) on a single attempt's time to response headers across credential lookup, dial, send, and waiting for headers. Precedence: pool member object -> pool-level -> model/member default. When an explicit `attempt_timeout_ms` expires before headers arrive, Busbar records a transient breaker failure on the lane and immediately fails over to the next member in the pool (or returns `504` if no member remains). Once headers arrive, `attempt_timeout_ms` stops applying so it never cuts a streaming body or a retryable error body.
- **Response-head timeout (`limits.upstream_request_timeout_secs`, default `300` s):** starts after dial and initial request send complete, waiting for upstream response headers. If it expires after request bytes were written, Busbar records a breaker failure, stops the walk, and returns `504` rather than risking a duplicate generation on another member (RFC 9110 §9.2.2).
- **Outer failover deadline (`failover.timeout_secs`, default `120` s):** wall-clock budget across credential lookup, dial, send, and response headers for all hops of a pool walk. If it expires **before** any request bytes are written, the walk stops with `503`, and the member waited on is charged a breaker failure unless it was reached with less than half of the budget left; if it expires **after** request bytes were written without a response head, Busbar records a breaker failure, stops the walk, and returns `504`.

None of these deadlines cuts a stream once response headers arrive: from then on only silence ends it, after 300 s without a body byte, or after `limits.upstream_request_timeout_secs` when that is longer. See the [configuration reference](https://getbusbar.com/docs/configuration/#per-attempt-timeouts-attempt_timeout_ms).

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

- **`reject`** (default): when Busbar itself sheds without a saved provider response (all members benched, unhealthy, budget-exhausted, refused by egress policy, pre-write failover deadline expiry, or a plane that rejects without retaining provider failures), return `503` with `Retry-After` (the soonest active breaker or provider cooldown expiry across the walk's pools, or `1` when no member has an active cooldown; connection failures before response headers and `3xx` redirects return `502`, and post-write response-head timeouts return `504`). When one or more upstream members answered with a retryable error (`429`, `503`, `529`) or indeterminate `500`, no backup member served, and the plane retained the failure, the plane replays the last provider's actual HTTP status (with cross-dialect `529` mapped to `503`), error body (reshaped into the caller's dialect envelope across dialects), and upstream `Retry-After` wire header (delta-seconds including `0`, or HTTP-date) without overwriting it or injecting a synthetic `Retry-After: 1` when absent.
- **`{ fallback_set: <name> }`**: route to another named pool (upgraded configs using `fallback_pool` or `fallback` are also accepted). Loop-guarded at runtime: up to 5 pools are walked per request, and cycles back to a visited pool are stopped.

Note: `least_bad` dispatch and `{ queue: { max_ms: <ms> } }` bounded waiting are not implemented in the current engine. Configuring `least_bad` or `queue` is treated as having no fallback set and falls through to `reject`.

The full value reference lives in **[Configuration → `on_exhausted`](/docs/configuration/#on_exhausted)**.

A synthetic `503` from Busbar pool exhaustion (when no saved provider error is replayed) sets `Retry-After` so clients and upstream proxies know how long to back off; when a plane replays a saved provider error, the provider's own status and `Retry-After` presence or absence stand. On `/metrics`, `busbar_plane_requests_total` tracks request outcomes (`outcome="refused"` when all members are ineligible/`no_route`, `outcome="error"` on failed/5xx responses). A rising error/refused rate combined with a falling `busbar_upstream_attempts_total` for the pool's lanes indicates breakers are tripping faster than they recover; check `busbar_breaker_trips_total` and `/stats` for individual lane state.

Multi-hop fallback chains (`primary → overflow → emergency`, up to 5 pools deep) work as long as they do not loop back to a visited pool. Runtime loops are caught by the loop guard and result in a `503`.

---
