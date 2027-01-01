# Verify-on-Call

Verify-on-Call is a plane-agnostic Core Concept in Busbar. Before dialing an upstream counterparty, Core's `TrustBook` verifies that the upstream's manifest (catalogue or named items) still matches its pinned or operator-approved SHA-256 digest. If the verification TTL has expired or the clock moved backwards, Core runs a single-flight coalesced sighting probe (`probe(TGT_SIGHT)`) and fails closed before dialing on drift, quarantine, or an unverified/stale sighting.

## How Core and Planes Split Responsibility

Core owns all trust policy, canonicalization, hashing, state, auditing, and metrics. Planes only fetch protocol-specific manifests:

1. **Plane opt-in (`PLANE_REVISION = 6`, additive):** A plane declares `FB_VERIFY_MANIFEST` in `D_FACTS` alongside `M_PROBE` in `D_METHODS`. (Existing rev 1..5 non-catalog `M_PROBE` sighting planes such as `tools` and `agents` remain supported for backward compatibility.)
2. **Sighting probe (`probe(TGT_SIGHT)`):** When Core needs a fresh sighting, it calls the plane's `probe` entry with `TGT_SIGHT`. Using `SightWriter`, the plane emits one raw JSON manifest document (`TR_MANIFEST_DOC`) and/or, after it, named manifest items (`TR_MANIFEST_ITEM`) with `SIGHT_RAW_JSON`, or marks the upstream unreachable with `SIGHT_STALE`.
3. **Core JCS + SHA-256:** Core canonicalizes raw JSON payloads using RFC 8785 (JCS) and computes SHA-256 digests in-process. Plugins do not implement custom canonicalizers or drift state machines.
4. **Single-flight coalescing:** Concurrent requests hitting the same expired counterparty coalesce behind one leader probe via a per-party `Notify` barrier so upstream endpoints are not hammered on TTL expiry.
5. **Fail-closed gate:** If the sighting drifts from the approved digest, Core quarantines the counterparty (or demotes the drifted item), persists the ruling/quarantine to the store, and refuses the dial with HTTP 403 (`R_NOT_TRUSTED`). If `SIGHT_STALE` is returned or the probe fails, Core preserves the last-seen digests, marks the party stale, and refuses the dial until a fresh verified sighting succeeds.

## Configuration

`recovery_backoff` is a uniform core member key available on every plane's `D_UPSTREAM_PATH`, while `verify_ttl` applies to planes declaring `FB_VERIFY_MANIFEST` (`tools`, `agents`, and custom rev-6 manifest-verified planes — planes lacking `FB_VERIFY_MANIFEST` such as `pools`, `decisions`, and `streams` refuse `verify_ttl` at startup):

```yaml
# Example for a manifest-verified plane (declaring FB_VERIFY_MANIFEST):
tools:
  servers:
    risk-v2:
      provider: risk-prod
      verify_ttl: 5s
      recovery_backoff: 30s

trust:
  tools:
    risk-v2:
      fingerprint: "sha256:..."
```

- **Duration syntax:** `<n><s|m|h|d>` (for example `0s`, `5s`, `1m`, `2h`, `1d`).
- **`0s`:** Verify on every call (still coalesced across concurrent callers).
- **Default:** `5s` when a counterparty is pinned or approved under `trust.<term>.<name>` and `verify_ttl` is omitted.
- **Initial approval:** A configured `fingerprint` under `trust.<term>.<name>` starts in `pending` state and returns HTTP `403` until an operator approves the sighted digest via `POST /trust/{instance}/{name}/approve` (or an equivalent admin ruling).
- **`recovery_backoff`:** Optional cooldown (default `5s`) throttling re-probes after a probe failure or `SIGHT_STALE` response; requests continue to fail closed during the backoff window.
- **Deprecated alias:** `reverify_ttl` is accepted as a deprecated alias for `verify_ttl` with a startup warning. Setting both `verify_ttl` and `reverify_ttl` on the same registration is refused at startup.
- **Startup capability check:** Configuring `verify_ttl` (or `reverify_ttl`) on a plane that lacks `FB_VERIFY_MANIFEST` (and is not a rev 1..5 non-catalog `M_PROBE` sighting plane) is refused at startup.

## Audit Rows and Metrics

Core records durable compliance audit rows in the ledger:

- `trust_verified`: emitted when an on-call probe succeeds and matches the approved digest.
- `trust_drift`: emitted when a sighting diverges from an approved digest.
- `trust_quarantined`: emitted when drift transitions a counterparty into quarantine.
- `destination_unverified`: emitted (with latch coalescing) when a dial is refused before connecting.

Core exposes two Prometheus metric families:

- `busbar_trust_verify_total{plane,outcome}` (`counter`): outcomes `verified`, `drifted`, `quarantined`, `unverified`.
- `busbar_trust_verify_duration_seconds{plane}` (`histogram`): latency of on-call sighting probes.
