# Delegated credentials

A key can hand a strict subset of its own authority to an agent or a tool as a short-lived,
self-contained token (`bbd_...`). A delegate is a token Busbar signs, never a stored key: minting
writes nothing to the Store, and every node that shares `auth.signing_key` accepts it at once.
The policy (`auth.policy.delegated_mint`) is off by default; see
[configuration](configuration.md#authpolicydelegated_mint-delegated-credentials).

The two routes are served beside `/auth/token` on the data listener. They are core's on every
boot: no plugin route may claim `/auth/delegate` or any path under it. They apply the same
transport rule as `/auth/token`: there is no extra plaintext-leg refusal on these routes, so a
deployment that terminates TLS in front of Busbar works unchanged.

## One token for one job

For a support assistant, keep the root key on the application backend. Give the root key the `delegator: support` label and grant it the support pool. On a deployment with a signing key, the following auth policy fragment permits that backend to issue short-lived delegates:

```yaml
auth:
  chain: [keys]
  signing_key: { file: /run/secrets/busbar-signing-key }
  policy:
    delegated_mint:
      enabled: true
      principals: { labels: { delegator: support } }
      max_ttl: 15m
groups:
  support-run-42:
    limits:
      - { budget: 250, per: total }
```

For one run, the backend sends `POST /auth/delegate` with its own bearer credential and this JSON body. The models plane's scope kind is `pool`. The root must already hold the named pool.

```json
{"scopes":{"pool":["support"]},"ttl_secs":300}
```

Hand only the returned `token` to the browser or sub-agent. It can use the support pool for up to five minutes. For a per-run budget, assign a dedicated root key to the run's group (here, `support-run-42`) and configure rates for the work. Its delegates spend against that group's total budget of 250 minor units. Delegates of a shared root share its limits. A separate spend ceiling on the sub-agent token itself is unavailable: any mint requesting `spend_ceiling_micros`, or any mint under `require_ceiling: true`, returns `403 BUSBAR-4055`.

See [budget enforcement by unit](configuration.md#groups) for what happens to admitted work as usage arrives.

Mint a separate token for a partner job and retain its returned `id` on the backend. End that job with `DELETE /auth/delegate/{id}`. Revoking a delegate also invalidates tokens descended from it. A delegate can revoke itself or a child it minted directly. A root key can revoke any of its delegates. This lets you end one partner's access while other jobs continue.

## Who may call

The caller presents a stored key (`bbk_...`) or a delegate (`bbd_...`) as a bearer credential,
judged by the deployment's data chain. A credential that carries no audience is accepted. A
credential bound to an audience is accepted on these two routes only when that audience is one
of the protected resources the issuer serves; no other route that is bound to no audience accepts
it. A sender-constrained (DPoP) presentation never yields a plain bearer delegate.

## `POST /auth/delegate`

Request body (JSON, unknown fields refused):

| Field | Type | Required | Meaning |
|---|---|---|---|
| `scopes` | object | yes | Per scope kind (a kind a loaded plane declares), the explicit, non-empty list of items asked for. Never `*`. Every item must be one the caller holds. |
| `ttl_secs` | integer | yes | Lifetime in seconds: above zero and at most the smaller of `delegated_mint.max_ttl` and `auth.policy.max_ttl`. The expiry is also clamped to the caller's own. |
| `audience` | string | no | When stated, must be the caller's own audience: a delegate keeps its caller's audience. |
| `spend_ceiling_micros` | integer | no | Reserved for a token-specific ceiling. Omit it in this build. Any supplied amount is refused. |

There is no `labels` field: a delegate's labels are its root key's.

Answer `200`:

```json
{ "id": "...", "token": "bbd_...", "exp": 1754006400 }
```

`token` is shown in this answer once and is never logged or stored. `id` names the delegate for
revoke and in the audit log. `exp` is the expiry in Unix seconds.

## `DELETE /auth/delegate/{id}`

Revokes one delegate. Answers `204`. Any id that is not a delegate of the caller's root key
(another root's, forged, or already past its expiry) answers `404`, so a caller learns nothing of
other ids. A delegate may revoke itself. The revoke takes effect at once on the node that answered
and on every other node within one revocation refresh (5 seconds); live connections on the token
are cut.

There is no `GET /auth/delegate`: nothing is stored to list.

## Refusals

Every refusal body is `{"code": "BUSBAR-NNNN", "error": "<rule>"}`, except `401` and `404`, which
carry no code.

| Status | Code | Route | When |
|---|---|---|---|
| `401` | none | both | No credential, or one the verifier refuses (expired, revoked, disabled, or bound to an audience that is not a protected resource). The same answer as every unverified caller. |
| `403` | `BUSBAR-4046` | mint | `auth.policy.delegated_mint` is not enabled. |
| `403` | `BUSBAR-4047` | mint | The root key is not one of `delegated_mint.principals`. |
| `403` | `BUSBAR-4048` | mint | The caller cannot delegate: an admin key, a ticket, a nested or hook child unit, a synthesized principal, or a credential verified under another governance. |
| `403` | `BUSBAR-4049` | mint | The credential was presented sender-constrained (DPoP). |
| `403` | `BUSBAR-4050` | mint | The root key's linked subject is held. |
| `403` | `BUSBAR-4051` | mint | A scope is invalid or not held by the caller. |
| `403` | `BUSBAR-4052` | mint | `audience` differs from the caller's own. |
| `403` | `BUSBAR-4053` | mint | `ttl_secs` is zero or above the cap, or the caller has no time left. |
| `403` | `BUSBAR-4054` | mint | The chain would exceed `delegated_mint.max_depth`. |
| `403` | `BUSBAR-4055` | mint | The request asks for a spend ceiling or the policy requires one. The verifier cannot enforce a token-specific ceiling. |
| `404` | none | revoke | The id is not a delegate of the caller's root key. |
| `413` | `BUSBAR-4057` | mint | The encoded token would exceed 4096 bytes. |
| `429` | `BUSBAR-4056` | both | The root key's per-node rate (`delegated_mint.rate`) is spent. |
| `503` | `BUSBAR-4058` | both | No delegate signer: `auth.signing_key` is absent, or the delegate keyset could not sign (a mint whose claims it refused, or a failed random source). Verification never answers it. |
| `503` | `BUSBAR-4059` | revoke | The Store did not take the revoke entry: the token is not revoked. Retry. |

A mint never needs the Store, so a Store outage does not refuse a mint. A node tracks the rate of at
most 65,536 root keys at once: while every tracked root key is inside its window, a root key it does
not yet track is answered `429` `BUSBAR-4056` as well.

## What a delegate is

- A session opened on a delegate ends at the token's expiry.
- Delegates share the root key's sessions, work and other owned items: they act as the root key,
  within their scopes, and their spend is the root key's.
- A delegated unit cannot mint tickets or open recoverable work in 1.6.0.
- Revoking, disabling or deleting the root key, narrowing its scopes, or rotating the signing key
  without the runbook below refuses its delegates: at once on the node that made the change, and
  on every other node within one revocation refresh.

## Rotating the signing key

Follow [Rotating the signing key with delegated credentials](configuration.md#rotating-the-signing-key-with-delegated-credentials):
add the new key as verify-only on every node, swap, and remove the old key after
`delegated_mint.max_ttl`. If the signing key is compromised, rotate in two applies minutes apart
(the emergency procedure there): swap with the leaked key FIRST in
`auth.signing_keys_verify_only`, wait for the re-seal to complete on every node (every node applied it and none logged BUSBAR-8024 since), then remove the leaked key at
once. Until then the leaked key still verifies the delegates signed with it; after it every live
delegate it signed is refused on every node, and, as for any signing-key rotation in 1.6.0, every
stored `bbk_` key is revoked too and must be minted again.
