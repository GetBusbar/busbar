# Caller connection qualification: MCP-CONNECTION-QUALIFICATION-S1

Round 1, 22 November 2026. This is the configured user-connection acceptance
scenario for the 1.6 candidate. Execution on the assembled candidate is pending;
neither a source assertion nor a website build is a qualification receipt.

## Candidate identity

| Component | Immutable revision |
| --- | --- |
| Engine integration baseline | `9c7d1452fe7277aa9926c3eba656f915c5107821` |
| Engine tests-only red | `5509f5eaa2921e9be2cda934875d7a9348acaa1a` |
| Previous selected MCP | `5d214fe67fe3888e42e3b983863e189aa66120eb` |
| Selected MCP correction | `d23678b118cd4266522a7d203956c8c9643b8201` |
| Selected MCP tests-only red | `c5de1809e8950357a3010b2790830c484e58a66d` |
| MCP standalone SDK | `cd197d58219f573fa55505d22ccc37a435809ea0` |
| Engine product fleet SDK | `c7d7883cd987e0611ae46d14ce8242a9f06325e0` |
| Configured OAuth plugin | `e03a4b3f16d8889ff7a8ee00771ab1c1ad22bdbc` |
| Durable SQLite plugin | `5e0afcdeaf1a8e5fd218e1ae122f08e17d5dc3cc` |

The selected MCP correction descends directly from the previous selected pin:
only `plane-mcp/src/session.rs` and the regression in
`plane-mcp-plugin/tests/flows.rs` differ. It ports the correction from parent
card `84b65934f0f46de4b00b658d1ca72ef2f04a298a` without importing unrelated MCP
development changes. The engine manifest, lockfile and product pin agree. The
assembled plugin uses the engine's local contract/ABI crates through its patches;
the standalone and fleet SDK revisions above are distinct inputs, not a claim
that they replace the assembled engine's source.

## Scenario and evidence

`dist/default/tests/e2e_caller_connection.rs` retains the existing scenario
`e2e_caller_connection_a_call_with_no_connection_answers_core_s_connect_url_and_only_its_caller_begins_the_login`.
It now drives the shipped binary through:

1. A missing connection returns core's exact opaque `-32042` consent URL, with
   no bare tool dispatch. Another caller cannot redeem it; redemption spends it.
2. The legitimate caller starts login, follows the configured TLS authorization
   endpoint, and returns through the public callback. The real configured OAuth
   plugin exchanges the code over TLS. The peer checks the actual S256 verifier,
   client, redirect URI and resource against its authorization request.
3. Callback completion redirects to `/`, and replay is refused with HTTP 400.
   The connected caller's tool call succeeds with the issued bearer. The other
   caller still receives consent-required and causes no upstream request.
4. The binary is killed and reaped, then restarted over the same real SQLite
   store and signing key, on the same ports and with identical plane/instance,
   subject and upstream names. The original caller key successfully calls again;
   the other caller and replayed callback remain refused. Exactly one token
   exchange and two successful tool dispatches are required.

The TLS authorization/token/tool peer is a controlled test fixture. The core,
configured auth plugin, TLS verification, signed SQLite plugin, callback routes
and subprocess restart use real product paths. This proves only the configured
flow when CI passes; it does not exercise provider metadata discovery, DCR/CIMD,
scope step-up, refresh rotation, revocation or external browser rendering.

Existing red evidence: engine pipeline 34961 job 120698 failed this scenario at
the first verification refusal (HTTP 502 `upstream_failed`, formerly line 465).
New tests require their own red run. The plugin regression requires the consent
URL to survive initial verification, with unchanged distrust, no dispatch,
duplicate/late-piece suppression and no URL in emitted/audit records. Both
tests-only and corrected candidates are submitted to CI; the engine uses
`[ci root-tests]`. Job IDs and actual results must be added after CI reports.
No local build or test was run; formatting and static diff checks only.

## Historical and capability boundaries

Website build job 126046 (pipeline 35857, marketing
`e766eeb6a2d9ae92d5d2d89ce96c31f37d89558c`) used engine
`bf5a82ce42406a52d5daa4335d97ff8636bf9e71`, MCP
`9ca3a580a34ac2c5f7f27bca74a479a000a4c7d4` and SDK
`87b5d5fa1042d26aa1fcfece65f036fe8ee254ec`. Its archived
`actual_mcp_tls_connections_isolate_bob_joe_refresh_and_revoke` invokes removed
`connections/*` RPCs. Neither that archive, `c_mcp_connect`'s fake auth/store
reader, nor the shared-bearer TLS test qualifies this current caller-bound flow.

CAPT-CONFORMANCE-S14 separately owns official-client conformance. Its recorded
pipeline 35452/job 123450 result was 731/733 tests passed, with two
`no_auth_vocabulary` failures. The existing explicit OWNER dependency for
config-schema/plugin-facing auth ownership migration remains; this card changes
no SEAM/ABI, admin revision, OpenAPI or shared service fixture.

Apps policy, capability negotiation and metadata/security tests in the parent
qualification report remain source evidence, not fresh pass receipts at this
pin. External clients own HTML sandboxing, CSP and trustworthy app-origin
distinctions. No rendering-client interoperability result or broader intended
1.6 capability scope is inferred from this configured connection scenario.
