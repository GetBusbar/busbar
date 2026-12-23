# Advisory: an upstream 429 is answered to the client as a 503

## Id

ADV-1.6.0-3

## Classification

Superseded in 1.6.0 (GitHub #1874). Previously recorded as an advisory describing shipped 1.5.x
behavior (not a SECURITY.md-scoped vulnerability) because it sits inside SECURITY.md's Scope
item "Denial of service against the gateway or its circuit breaker" / "The circuit breaker
mis-attributing a client fault as an upstream fault (or vice versa)." Measured here to answer the
mis-attribution question directly: it is not a mis-attribution.

## Summary

On 1.5.x (and early 1.6.0 builds before the #1874 fix), when a single-member lane's upstream
answered `429 Too Many Requests`, Busbar's own client-facing response for that request was
`503 Service Unavailable` with kind `overloaded`, not a relayed 429.

Starting with the 1.6.0 fixes for GitHub #1874 and #1875, the engine no longer short-circuits
upstream `429`/`5xx` response heads before feeding them to the plane: the plane classifies the
error (still triggering failover on explicit pre-execution refusals `429`, `503`, `529`, and
auth/billing/context-length when another eligible member exists, while stopping without replaying
indeterminate `500` errors per RFC 9110 section 9.2.2) and, where the plane retains provider
failures (such as `busbar-plane-llm`), `P_EXHAUSTED` replays the provider's actual HTTP status,
body (reshaped into the caller's dialect envelope across dialects), non-governed headers on
same-dialect replays, and any upstream `Retry-After` wire header (delta-seconds including `0`, or
an HTTP-date) across both same-dialect and cross-dialect replays without overwriting it or
manufacturing a synthetic `Retry-After: 1` when absent. Busbar returns its own synthetic `503` with
`Retry-After` (the soonest active breaker or provider cooldown expiry across the walk's pools, or
`1` when no member has an active cooldown) whenever no saved provider response is replayed (e.g.,
all members benched or unhealthy, egress refusal, failover deadline expiry before any request byte
is written, or a plane that rejects without retaining provider failures), while transport failures,
3xx redirects, and unsaved indeterminate failures return `502` (or `504` on post-write response-head
timeout).

### Mechanism (historical 1.5.x behavior)

1. In earlier builds (`crates/busbar-engine/src/exchange.rs`), before the first response byte
   reached the client, an upstream `429` was handled as a transient upstream fault alongside `408`
   and `5xx` rather than being relayed verbatim. (The standalone classifier crate
   `crates/busbar-kernel-breaker/src/classify.rs` and `port.rs` likewise maps
   `WireFault::RateLimit` to `Disposition::TransientUpstream`.)
2. Recording the failure against the lane breaker (`LaneStats::record` in
   `crates/busbar-engine/src/pipeline.rs`) depends on credential ownership and the consecutive
   failure threshold:
   - On gateway-owned credentials, each transient failure increments the lane's consecutive failure
     streak, and the breaker trips only when the streak reaches `breaker.trip.consecutive_n`
     (default `3`). A single `429` therefore does not necessarily trip the breaker on its own unless
     `consecutive_n` is set to `1` or prior consecutive failures have already accumulated.
   - On caller-owned credentials (passthrough / caller-presented credentials), `callers_fault` in
     `crates/busbar-engine/src/exchange.rs` marks `429` as unpenalized, so the breaker does not
     increment the lane's streak or arm a cooldown.
3. Once the walk has no member that succeeds (for example, a single-member lane whose attempt
   returns `429`), Busbar answers the client with status `503 Service Unavailable` rather than a
   relayed `429`, with `Retry-After` taken from the upstream's integer `Retry-After` delta-seconds
   clamped to `1..=300` (defaulting to `1` when absent or non-numeric). Busbar's own inbound
   capacity refusals (`UNAVAILABLE` in `crates/busbar-engine/src/pipeline.rs`) also answer `503`
   with `Retry-After: 1`. The exhaustion body for an LLM lane is built by the LLM plane plugin; its
   own documentation is authoritative for the exact payload.

## Affected versions

Every 1.5.x release (fixed in 1.6.0 via GitHub #1874).

## Impact

A client that specifically branches on HTTP 429 (e.g., to apply provider-specific backoff, or to
surface a "rate limited" state distinct from "service unavailable" to its own end users) will not
see that status from Busbar for an upstream rate limit: it will see 503. The `Retry-After` header
is forwarded from integer upstream delta-seconds clamped to `1..=300` seconds (defaulting to `1` if
absent or non-integer), so backoff hints above 300 seconds are capped at 300s rather than preserved
verbatim, and status-code semantics differ from a direct-to-provider integration. This is not a
mis-attribution in the circuit breaker's own terms: a rate limit on gateway-owned credentials is
treated as transient-upstream (counting toward `consecutive_n`, while caller-owned credentials are
exempt and never penalize the lane), and the choice of client-facing status code is a separate,
deliberate design decision layered on top of that classification.

## Severity per SECURITY.md

Not a vulnerability under SECURITY.md's Scope list. It is shipped, intended behavior: the
breaker's classification of `RateLimit -> TransientUpstream` is correct (see Mechanism), and the
503-with-Retry-After response is a documented design choice (the shared `overloaded` kind), not an
unattributed fault. No severity band applies; recorded as an advisory for operator/client-
integrator awareness, not as a fix-tracked defect.

## Evidence

- `crates/busbar-engine/src/exchange.rs` (prior to #1874): treated upstream `429` on pre-first-byte
  walks as a core-short-circuited transient, clamped integer `Retry-After` to `1..=300` seconds
  (default `1`), and exempted caller-owned credentials via `callers_fault`.
- `crates/busbar-engine/src/pipeline.rs`: `LaneStats::record_with_retry_after` trips once
  `streak >= trip` (default `consecutive_n: 3` from `crates/busbar-config/src/planes.rs`) and
  honors upstream `Retry-After` cooldowns bounded by `limits.max_honored_retry_after_secs`;
  `UNAVAILABLE` handles gateway capacity refusals with `503` and `Retry-After: 1`.
- `crates/busbar-kernel-breaker/src/classify.rs` and `port.rs`: standalone breaker classifier maps
  `WireFault::RateLimit` to `Disposition::TransientUpstream` and carries `retry_after`.

## Remediation / operator action

Upgrade to 1.6.0 (with the #1874 fix): an exhausted pool or single-member lane on a saving plane
now replays the upstream's own status code (`429`, `500`, `503`, `529`, with cross-dialect `529`
mapped to `503`), error body (reshaped across dialects), and `Retry-After` wire header presence or
absence directly, while multi-member failover pools still fail over to healthy backups on confirmed
pre-execution refusals. Synthetic gateway-level `503` exhaustion (all members benched or unhealthy,
egress refusal, pre-write failover deadline expiry, or planes that reject without retaining provider
failures) answers `503` with `Retry-After` equal to the soonest active cooldown expiry across the
walk's pools (or `1` when none is cooling down), while connection failures before response headers
and `3xx` redirects return `502` (or `504` on post-write response-head timeout).

On 1.5.x, keying off the presence of `Retry-After` or assuming a unique `overloaded`
kind is not a reliable way to distinguish an upstream `429` from gateway-level saturation, because
Busbar's own capacity refusals (`503` with `error.code: "unavailable"`) and no-eligible-member pool
exhaustion responses also emit `503` with `Retry-After: 1`. Operators and client integrators should
distinguish gateway capacity refusals from plane exhaustion by inspecting the error payload
(`error.code: "unavailable"` for core capacity shedding versus the plane's exhaustion response),
rely on operator metrics and logs to separate upstream rate limits from gateway saturation, or
configure a multi-member pool so a single upstream's rate limit does not exhaust the pool.

## Backport

None proposed; not a defect.

## Credit

Internal audit.
