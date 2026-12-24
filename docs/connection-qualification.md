# Caller connection qualification

This note describes the configured per-user MCP OAuth connection acceptance scenario for 1.6.

## Scenario and evidence

`dist/default/tests/e2e_caller_connection.rs` runs
`e2e_caller_connection_a_call_with_no_connection_answers_core_s_connect_url_and_only_its_caller_begins_the_login`,
driving the shipped binary through the following steps:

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

The TLS authorization, token and tool peer is a controlled test fixture. The core,
configured auth plugin, TLS verification, signed SQLite plugin, callback routes
and subprocess restart use real product paths. This scenario covers the configured
connection flow; it does not exercise provider metadata discovery, DCR/CIMD,
scope step-up, refresh rotation, revocation or external browser rendering.

## Scope and boundaries

Official-client conformance is validated separately by the MCP conformance suite.
External clients own HTML sandboxing, CSP and trustworthy app-origin distinctions.
No rendering-client interoperability result is inferred from this configured
connection scenario.
