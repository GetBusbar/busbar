# Advisory: an upstream 429 is answered to the client as a 503

## Id

ADV-1.6.0-3

## Classification

Working-as-designed circuit-breaker behavior, not a defect. Recorded as an advisory because it
is surprising to a client integrator and sits inside SECURITY.md's Scope item "Denial of service
against the gateway or its circuit breaker" / "The circuit breaker mis-attributing a client
fault as an upstream fault (or vice versa)." Measured here to answer the mis-attribution
question directly: it is not a mis-attribution.

## Summary

When a single-member lane's upstream answers `429 Too Many Requests`, Busbar's own client-facing
response for that request is `503 Service Unavailable` with kind `overloaded`, not a relayed 429.
This is shipped behavior across the 1.5.x line and is the 1.6.0 behavior too.

### Mechanism

1. In the live request walk (`crates/busbar-engine/src/exchange.rs`), on repeatable walks before the
   first response byte reaches the client, an upstream `429` is handled as a transient upstream
   fault alongside `408` and `5xx` rather than being relayed verbatim. (The standalone classifier
   crate `crates/busbar-kernel-breaker/src/classify.rs` and `port.rs` likewise maps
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

Every 1.5.x release and 1.6.0.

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

- `crates/busbar-engine/src/exchange.rs`: treats upstream `429` on repeatable pre-first-byte walks
  as transient, clamps integer `Retry-After` to `1..=300` seconds (default `1`), and exempts
  caller-owned credentials via `callers_fault`.
- `crates/busbar-engine/src/pipeline.rs`: `LaneStats::record` trips only once `streak >= trip`
  (default `consecutive_n: 3` from `crates/busbar-config/src/planes.rs`); `UNAVAILABLE` handles
  gateway capacity refusals with `503` and `Retry-After: 1`.
- `crates/busbar-kernel-breaker/src/classify.rs` and `port.rs`: standalone breaker classifier maps
  `WireFault::RateLimit` to `Disposition::TransientUpstream` and carries `retry_after`.
- The client-facing 503 for an exhausted LLM lane is the LLM plane plugin's; it was not re-measured
  from this tree.

## Remediation / operator action

No code change proposed. Keying off the presence of `Retry-After` or assuming a unique `overloaded`
kind is not a reliable way to distinguish an upstream `429` from gateway-level saturation, because
Busbar's own capacity refusals (`503` with `error.code: "unavailable"`) and no-eligible-member pool
exhaustion responses also emit `503` with `Retry-After: 1`. Operators and client integrators should
distinguish gateway capacity refusals from plane exhaustion by inspecting the error payload
(`error.code: "unavailable"` for core capacity shedding versus the plane's exhaustion response),
rely on operator metrics and logs to separate upstream rate limits from gateway saturation, or
configure a multi-member pool so a single upstream's rate limit does not exhaust the pool. If
distinguishing 429-from-upstream as a first-class client-visible status is wanted, that is a
wire-contract change scoped beyond this advisory (it would mean relaying upstream status codes
verbatim, which the gateway does not do today by design).

## Backport

None proposed; not a defect.

## Credit

Internal audit.
