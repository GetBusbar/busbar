# Busbar Threat Model

This document scopes what Busbar 1.6.0 defends against, so a security reviewer gets a map instead of
"read the whole tree." It states the trust boundaries, the assets Busbar guards, the threats we
design against, and where the relevant mechanisms live. The
[security posture](docs/security/1.6.0-security-posture.md) gives the trust, audit, storage and
TLS mechanisms below in more detail, with their source paths.

Report anything this model misses per [SECURITY.md](SECURITY.md).

## System in one paragraph

Busbar is a single binary that sits between your applications and the services they call: LLM
providers first, and in 1.6.0 also MCP tool servers, A2A agents, decision services and streaming
endpoints. The binary is a thin **kernel** (crates `busbar-kernel*`, `busbar-contract`,
`busbar-core-connector`, `busbar-core-admin`, `busbar-core-oauth2`) that hosts **plugins** of seven
kinds: store, secret, auth, hook, export, **plane** (a family of protocols: llm, mcp, a2a, decisions,
streaming) and **transport** (how bytes move). Every plugin, whether compiled into the binary or
dropped into the plugins directory, talks to the kernel over the same `repr(C)` memory ABI and is
loaded and validated by the same code (`crates/plugin-loader/src/admit.rs`). The kernel holds
the credentials, enforces authentication, routing, failover, rate and budget governance and TLS, and
owns every outbound connection through one connector. Busbar has **no hosted tier**; it dials only
destinations your configuration names (providers, tool servers, agents, identity providers, hook and
export endpoints, store backends, plugin fetch URLs), endpoints those name in turn (an identity
provider's discovered keys URL), and, where a feature you enable lets a caller name one (an OAuth
client metadata document, an A2A push URL), that caller-named destination; the destination guard
judges every one (`crates/busbar-core-connector/src/guard.rs`). Governance state lives in the store you
configure: a `store:` block selects an available Store plugin. Linked plugins depend on the
assembled distribution; core does not guarantee that a memory Store is compiled in
(`crates/busbar-kernel/src/tests/central2_missing_plugin_tests.rs`). A Store's declared durability
determines restart survival. An ephemeral Store loses keys, usage, configuration mutations and
audit history with the process; a successful write does not make it crash-durable
(`crates/busbar-kernel/src/persistence/journal/runtime.rs`).

## Trust boundaries

1. **Client → data listener.** Untrusted or semi-trusted callers send requests to the data listener:
   LLM inference, and when configured the MCP, A2A, decisions and streaming planes, the OAuth2
   authorization server, and plugin routes. Everything in a request body or header is
   attacker-controlled.
2. **Kernel → remote counterparty.** Busbar makes credential-bearing calls to providers, MCP tool
   servers, A2A agents and other configured upstreams. Their responses, and their advertised tool
   lists and agent cards, are semi-trusted: a hostile upstream must not escalate into Busbar or
   change what callers are allowed to invoke.
3. **Kernel → network (the connector).** Every outbound connection, from any plane, transport or
   plugin that follows the ABI, is dialled by the kernel's connector after the destination guard has
   judged the name and every address it resolved to.
4. **Operator → admin listener.** Config, virtual keys, trust approvals, plugin rollback and hooks
   are managed through a **separate admin listener** (its own socket, loopback by default). Crossing
   it requires admin authentication and, when exposed off-loopback, mutual TLS.
5. **Operator → configuration and secrets.** `config.yaml`, `providers.yaml` and the secret sources
   they reference (`{ env: }`, `{ file: }`, a secret plugin) are trusted operator input, but Busbar
   still validates them so a typo does not become a vulnerability.
6. **Kernel ↔ plugin (new in 1.6.0).** A plugin is native code in Busbar's process. Compiled-in
   plugins are trusted by the build; dropped-in plugins cross a signature and version check before
   they load. Inside the process the ABI is a contract, not a wall (see T9 and T10).
7. **Distribution.** The Busbar binary, its images and the plugin tarballs an operator downloads or
   lets Busbar fetch.

## Assets

- **Provider and upstream credentials** (API keys, AWS SigV4 secrets, OAuth client secrets and
  service-account keys, credentials for tool servers, agents, stores and export endpoints).
- **Recoverable credentials Busbar mints** (signed-request secrets kept so Busbar can sign on a
  caller's behalf). Newly minted recoverable credentials are sealed with AES-256-GCM before
  storage, under a key derived from `auth.signing_key`. Minting refuses without a signing key
  (`crates/busbar-kernel/src/governance/at_rest.rs`, `identity_runtime.rs`). Legacy `v1:plain:`
  rows: a node without `auth.signing_key` keeps reading them. A node with one re-seals them in its
  boot pass and, once that pass completes, refuses a plain row it meets until it restarts (the next
  boot re-seals any plain row it finds); a key added by a reload re-seals rows but does not start
  the refusal, and a pass that does not complete (BUSBAR-8024) leaves plain rows accepted until the
  next boot. Rows of revoked credentials are not re-sealed, and the new-write protection does not
  change existing backups. Protect the signing key separately from store access. See T10.
- **The token-signing key** (`auth.signing_key`). Virtual keys are Ed25519-signed `bbk_` tokens
  (`crates/busbar-kernel/src/governance/signing.rs`); whoever holds this key can mint them.
- **The deployment keyset**, used for audit page stamps and checkpoint signatures. The production
  binding obtains it through the configured Store's identity owner and confirms its Bootstrap
  record (`crates/busbar/src/root/keyset.rs`, `bind_key`, `bind_split`). The production path
  chooses `LiveSigner::Delegated`: a fresh per-boot key that the deployment key certifies with a
  node-bound `audit.notary_delegation.v1` line (see T12); there is no remote key custody. The durability builder does not open the legacy
  `data_dir` (`crates/busbar/src/root/durability/mod.rs`). Protect key custody separately from
  audit storage; control of both permits history to be re-signed.
- **Admin credentials** (admin tokens, the admin-plane mTLS client certificates).
- **Trust approvals** (the tool and agent fingerprints an operator approved; see T11).
- **Plugin verification authorities**: named release roots embedded at build time and the scoped
  publisher keys the operator configures (`crates/plugin-loader/src/sign.rs`). Release roots,
  delegated release keys, audit keys and TLS trust anchors have separate roles.
- **Backend identity** (which upstream served a request; leaking it is a fingerprinting aid).
- **Availability** (the gateway and its circuit-breaker state).

## Threats and mitigations

### T1: SSRF via a configured or request-derived destination (boundaries 2, 3, 5)
A `base_url`, `path`, `path_base`, OAuth `token_url`, tool-server or agent URL, export endpoint or
plugin fetch URL that reaches cloud metadata or an internal address would send credential-bearing
traffic there. **Mitigation, two layers:**
- **At load**, a denylist blocks cloud-metadata hosts (`ssrf_blocked_host`,
  `crates/busbar-kernel-egress/src/trust/net.rs`), after normalizing the authority the way a
  connecting client would: backslash to slash, userinfo stripped, percent-decoding, trailing dot,
  whitespace and control characters, IDNA, and alternate IPv4 spellings (decimal, hex, octal,
  IPv4-mapped IPv6) (`crates/busbar-plugin-sdk/src/net.rs`). `path` and `path_base` must begin with
  `/` and the composed URL is re-checked; a provider's `token_url` is checked when its auth plugin
  opens, if the plugin declares it as an endpoint (the bundled OAuth plugin does): a cloud-metadata
  host is refused, and plain `http` is accepted only to a loopback host with
  `providers.<name>.insecure_transport`; the connector judges every dial again
  (`crates/plugin-loader/src/instance.rs`, `crates/busbar-kernel/src/config/min3.rs`).
- **At connect**, the destination guard in the connector judges every dial whatever dialled it
  (`crates/busbar-core-connector/src/guard.rs`): the name before resolution, then **every** address
  it resolved to; one refused address refuses the whole answer, and the connector dials exactly the
  address it judged (`crates/busbar-core-connector/src/process.rs`), so a DNS-rebinding answer cannot
  slip an internal address past the check. Cloud metadata and IPv6 link-local are refused in every
  egress class unless an IP or CIDR allowlist entry names them; private and loopback addresses are refused in
  every egress class (provider, request-derived, operator infrastructure such as an identity provider, secret
  service, directory or store, export, hook and open-web destinations) unless the operator's allowlist names the
  destination (a provider's or registration's `allow_private`, a plugin instance's `private_reach`), while
  `block_private_addresses` holds; a URL written in `config.yaml` is not consent (tests
  `private_is_refused_in_every_class_without_the_operators_reach` and
  `a_configured_open_web_target_keeps_its_class_and_is_refused_a_private_address`,
  `crates/busbar-core-connector/src/tests/guard_tests.rs`). The egress proxy the operator configures is exempt:
  it is the operator's own and lends no reach to what is dialled through it.
- The connector never follows a redirect (test `a_redirect_is_the_answer_and_is_not_followed`,
  `crates/busbar-core-connector/src/tests/need_exchange_tests.rs`).

**Limit:** an export plugin's declared endpoint is judged when its `check` runs (`--validate` and boot).
A plaintext destination without the instance's `insecure_transport` is refused as BUSBAR-3160, a cloud-metadata
host as BUSBAR-3132, and a private-reach endpoint the operator did not write as BUSBAR-3164; each refuses the
configuration naming the instance (`crates/plugin-loader/src/instance.rs`, `judge_endpoints`;
`crates/busbar/src/root/min3_boot.rs`, `export_refusals`). A private or loopback address that only the dial can
see (an open-web destination, or a name that resolves to one) is not judged then: each delivery is refused at
the dial as BUSBAR-5051, and the exporter stays enabled with its breaker open. Plugin fetch refuses plain `http`
on every host (`crates/busbar-core-connector/src/fetch.rs`: there is no plaintext download).

### T2: Front-door authentication bypass (boundary 1)
**Mitigation:** the auth chain fails **closed**: a request no auth method accepts is denied
(`crates/busbar-kernel/src/auth/mod.rs`). Empty or absent credentials are rejected before any
lookup. Virtual keys are Ed25519-signed tokens checked by signature, expiry, revocation and
generation (`crates/busbar-kernel/src/governance/signing.rs`); plane tokens are audience-bound.
Admin token comparison is constant-time over SHA-256 digests, folding both carriers without a
short-circuit (`busbar-auth-admin-tokens` plugin). SigV4 ingress compares the signature in constant
time and answers an unknown access-key-id with a dummy secret, so it is indistinguishable from a bad
signature (`busbar-auth-sigv4` plugin; `crates/busbar/src/root/credentials.rs`). A data-plane
caller that is not verified gets one answer whatever was wrong: no credential, or one that does not
verify (wrong, expired, or issued for another audience), gets the same 401 status and body
(`crates/busbar-kernel/src/auth/core_answer.rs`). As RFC 6750 requires, a presented credential that
was refused adds `error="invalid_token"` to the `WWW-Authenticate` challenge, so a caller learns that
it presented something, not why it was refused.

**Limit:** a native 1.6.0 configuration with missing `auth:` or an empty `auth.chain` is refused.
An explicit `auth.chain: [anonymous]` lets callers use the resources granted by its role bindings
without a credential. When migrating a 1.5.5 configuration whose `auth:` is absent or null, the
upgrade preserves its open relay by writing the anonymous chain and a wildcard grant. The upgrade
reports BUSBAR-8014 and warns that any caller who can reach the listener can spend the configured
provider credentials (`crates/busbar-migrate/src/migrate_1_6.rs`).

**Unauthenticated by design:** the health endpoints `/healthz`, `/livez` and `/readyz` on both
listeners; `/.well-known/oauth-protected-resource`; routes whose handler judges its own caller rather
than the front-door chain: `/auth/token` and `/auth/delegate`, which run the auth chain themselves,
connection callbacks (bound to a one-time state), directory provisioning and routes a plane declares
public; and, when `issuer:` is configured, the OAuth2 authorization server's metadata, JWKS,
authorize, token, device authorization, revocation, dynamic registration and PAR endpoints, which
authenticate clients themselves (`crates/busbar-kernel/src/off_path/router.rs`,
`crates/busbar-core-oauth2/src/mount.rs`).
Dynamic client registration is always on while the authorization server is on.

### T3: Credential leakage (boundaries 1, 2, 6)
A key must never reach a log, a host it is not for, or any client but the one it is issued to.
**Mitigation:** secrets are held as
`Secret<T>`, whose `Debug` and `Display` print `[REDACTED]`
(`crates/busbar-contract/src/redacted.rs`); the per-attempt type carrying a provider key and the
credential and virtual-key records have hand-written redacting `Debug` impls
(`crates/busbar-kernel/src/plane_driver/route_input.rs`, `crates/busbar-contract/src/records.rs`).
OAuth mint failures report only the token endpoint's status and its OAuth `error` code (a plain word
of at most 64 characters), never the rest of the reply, the assertion or the secret
(`busbar-auth-oauth` plugin, `auth-oauth/src/token.rs`). Credential-type headers from the caller
are stripped before any plane sees the request (`crates/busbar-kernel/src/plane_driver/port.rs`,
`is_withheld_by_core`: core's `authorization`, `proxy-authorization` and `cookie`, plus the fields the
distribution states in `[package.metadata.busbar.client-credentials]` and its retired operator header, in every
build whatever planes it links; a build stating none does not start), so a caller's credential is never relayed upstream,
except where a pool member opts in: a bring-your-own-key member (`upstream_credentials: passthrough`)
sends the caller's own key to that member's provider, in the provider's own carrier and nowhere else,
and a `connection` member sends the grant the caller connected for that provider
(`crates/busbar-kernel/src/plane_driver/far_end.rs`; see `pools` in docs/configuration.md). On cross-dialect routes upstream
errors are re-enveloped, not relayed (the `busbar-plane-llm` repository, `plane-models/src/exchange/reply/failure.rs`).

**Limits:** on same-dialect LLM routes, and on the decisions plane, caller headers other than
credential headers and Busbar's governed set are forwarded upstream so Busbar stays transparent
(`busbar-plane-llm` repository, `plane-llm/src/exchange/attempt.rs`); a same-dialect client error is relayed
verbatim. Plugins receive the credentials they are configured with as plaintext (see T10).

### T4: Outbound-signing correctness (boundary 2)
A mis-signed AWS request is a functional and trust failure. **Mitigation:** the SigV4 signer
(`busbar-auth-sigv4` plugin) signs the wire target the LLM plane sends, and the end-to-end test
recomputes the signature from the bytes the upstream actually received, the way AWS does, and
asserts it matches (`dist/default/tests/sigv4_both_ways.rs`,
`sigv4_is_verified_inbound_and_signed_outbound`). **Limit:** that test covers a Bedrock model id
containing `:` and no query string; it is not a general fuzz of path encodings.

### T5: Admin-plane exposure (boundary 4)
The control plane must not be reachable from the data port and must not be silently exposed.
**Mitigation:** admin routes, and plugin routes declared at admin level, are mounted only on the
admin listener (`crates/busbar/src/main.rs`, `crates/busbar-kernel/src/router.rs`). Boot is refused
when the admin listener binds anything but loopback or `localhost` without `admin_tls.client_ca` (or with
`admin_tls.client_auth: optional`, which lets a client without a certificate through and so is not mTLS),
unless `admin_require_mtls: false` is set explicitly; the retired `admin_insecure` key is refused,
never rewritten: a 1.6.0 configuration holding it fails the strict parse as an unknown key, and the
first-boot migration refuses an unstamped configuration that still holds it, naming its inverted
replacement `admin_require_mtls` (`crates/busbar-kernel/src/config/mod.rs`, `crates/busbar-migrate/src/legacy_markers.rs`). A hostname is treated as exposed without resolving
it. The admin scope a request needs is derived from method and path only, never the body
(`crates/busbar-kernel/src/admin/scope.rs`, `admin_required_scope`): `GET` and `HEAD` need read-only,
every other method outside two named dry-run paths needs full.

**OAuth2 operator approval:** the consent and device approval pages require an admin credential for
both GET and POST. They are mounted on the admin listener and inherit its TLS and mTLS settings.
The public device authorization endpoint is on the data listener (`crates/busbar-core-oauth2/src/mount.rs`).

### T6: Routing confusion, breaker-state leakage and over-spend (boundary 1, availability)
A request must not be mis-routed, and one caller's failures must not corrupt another's routing.
**Mitigation:** circuit-breaker cells are per (pool, destination)
(`crates/busbar-kernel-breaker/src/lib.rs`); a hostile `Retry-After` is clamped (default ceiling
86,400 s, `crates/busbar-kernel/src/config/limits.rs`) with saturating arithmetic
(`crates/busbar-kernel-breaker/src/cell.rs`). The request budget is a compare-and-swap loop.
Usage is stored as exact counts (millionths of a unit, and whole requests) with the price period each was earned in; rate cards are stored as dated history. A caller's spend is derived from these, not read from a stored balance, and on each node is checked against the cap under the same held locks as the charge made at admission. Apart from the configured prices, fees and budgets, two figures in the store are money: on any store but the in-memory one, the spend credit granted to the nodes per budget and window, in the budget's minor units; and the overshoot in micro-units on the audit row of a session that outruns an `on_exhaustion: finish` budget (`crates/busbar-kernel/src/governance/state.rs`, `try_admit`).

**Limits:** a clamped `Retry-After` can still park a destination for up to the ceiling.
A `budget` refuses a request once recorded spend has reached the cap (or, with `on_exhaust: downgrade`, sends it to the pool named in `downgrade_to`). It reserves a request's expected cost beforehand only where the operator sets `expected_units` for that plane, which has no default. A request whose reservation does not fit is refused before the upstream is called, and a fallback is reserved again at the new member's price. Spend can still pass the cap: without `expected_units`, every request in flight can add its full cost; with it, use above the expectation, units with no expectation, nested calls and requests served over stdin/stdout are not covered. Reservations are held in each node's memory, so requests in flight on different nodes do not see each other's. A `tokens` limit, or a limit on any other usage count, reserves nothing. A live session is cut at the usage report that exhausts a budget, unless that limit sets `on_exhaustion: finish` (`crates/busbar-kernel/src/governance/money_hold.rs`,
`crates/busbar-kernel/src/plane_driver/money.rs`). **Rewrite failure has distinct outcomes.** An optional
transform failure can retain the original content; `on_error: reject` converts a transform
failure to refusal. A returned rewrite that cannot be projected onto the protocol is that call's
failure: the hook's fallbacks are heard (one that refuses refuses the request), then its `on_error`
decides. `reject`, the default for a hook granted to rewrite the prompt, refuses the request; any
other `on_error` sends the original body unchanged
(`crates/busbar-kernel/src/plane_driver/port_hooks/stage.rs`). A not-applicable transform or content omitted from
the hook's view is a separate case: it does not establish that redaction occurred
(`crates/busbar-kernel/src/hooks/mod.rs`, `crates/busbar-kernel/src/plane_driver/hooks.rs`). Mandatory redaction must
select rejection on failure and cover every content path it intends to protect.

### T7: Denial of service (boundaries 1, 2, availability)
**Mitigation:** every buffering site is bounded: the inbound body limit
(`crates/busbar-kernel/src/router.rs`); the SigV4 pre-auth buffer (413 at the cap,
`crates/busbar-kernel/src/auth/mod.rs`); upstream error reads (256 KiB,
`crates/busbar-kernel/src/plane_driver/far_end.rs`); the cross-protocol translate buffer (32 MiB,
500 on overflow, `crates/busbar-kernel-egress/src/upstream.rs`); stream reassembly (16 MiB,
`busbar-plane-llm` repository, `plane-llm/src/codec/`); the usage-tap buffer; the A2A card fetch (512 KiB, 10 s);
plugin fetch (256 MiB). No request-path regex; JSON depth is capped at 128; the runtime client does
no decompression. Tap fan-out is semaphore-capped and drops on saturation
(`crates/busbar-kernel/src/hooks/taps.rs`); export deliveries pass a per-instance admission gate.
Timeouts bound connect and overall duration (`upstream_request_timeout_secs`, default 300 s).
**Limit:** a per-attempt time-to-first-byte bound applies only where a pool member sets
`attempt_timeout_ms`; otherwise the first byte is bounded by the remaining overall budget.

The native listener has an absolute first-complete-header deadline,
`limits.request_body_read_timeout_secs` (default 30 s), from when plaintext IO becomes available
(after the TLS handshake, which `limits.tls_handshake_timeout_secs`, default 10 s, bounds), including
protocol detection (`crates/busbar/src/root/listener_native.rs`). After the first request,
HTTP/2 connections close after 30 seconds with no active handler or unfinished request/response
body; an HTTP/1 keep-alive or HTTP/2 connection with no active request closes 30 s after its last
request. Control frames cannot extend either deadline. Owned deadline closure drops transport IO
directly, including when writes block. Normal shutdown and read-drain share a 30-second total
budget; admission capacity follows actual IO through that drain. These policies do not change
plugin-framed session upgrades or datagram lifetimes.

**Active output stall (#102):** the native listener bounds every write it makes. Each batch of
output a connection's framer answers (response bytes, a flush, a close) has one absolute deadline,
`limits.upstream_request_timeout_secs` from when the batch starts; partial progress does not extend
it, so a peer that stops reading, or reads one byte at a time, loses the connection with a timeout
once the deadline passes. The connection is dropped directly, without a protocol shutdown that a
stalled peer could block, and its connection slot and admission storage are released with it.
Core's own close (drain at shutdown or reload) is bounded the same way by the shorter of that
deadline and the drain grace. Tests: `a_peer_that_stops_reading_is_closed_at_the_write_timeout`,
`a_slow_reader_cannot_extend_the_write_deadline_with_partial_progress` and
`a_core_drain_close_to_a_stopped_reader_is_bounded_by_the_drain_grace`
(`crates/busbar-core-connector/src/tests/transport_session_tests.rs`).

### T8: Supply-chain tampering (boundary 7)
A backdoored binary, image or plugin is detectable. **Mitigation:** release files are signed in the
release pipeline, never in a GitHub workflow (a source rule,
`crates/busbar-contract/tests/source_rules/workflows.rs`, keeps GitHub Actions out of release
signing).
Dropped-in plugins are signature-checked before they load (see the plugin threat below).
Dependency checks use `deny.toml` through internal CI. GitHub is a public source mirror only.


**Release signing:** every 1.6.0 release artifact (each platform archive, `SHA256SUMS`, the SBOM
and the OpenAPI document) and every container image index is signed with the engine artifacts key,
an ECDSA P-256 cosign key ([`release/engine-artifacts.pub`](release/engine-artifacts.pub)). Each
signature carries an RFC 3161 timestamp; no transparency log is used. Signed SLSA v1 provenance covers
`SHA256SUMS`. Deploy images by digest. The verification steps for binaries, images and plugins are
in [docs/verify.md](https://getbusbar.com/docs/verify/).

First-party plugins are verified when the loader loads them: the plugin keys document must be signed by a
root key compiled into the binary, and the release manifest must be signed by the release signer that
document names and list the plugin's exact SHA-256 for this target. A plugin that fails any link is refused.
A verified plugin does not authenticate its host engine.

### T9: Malicious or tampered plugin (boundary 6)
A plugin is native code in Busbar's process with the process's privileges, so a hostile plugin is a
code-execution foothold. **Mitigation:**
- **Off by default.** `plugins.enabled` defaults to `false`; with it off, Busbar does not scan,
  admit or load anything in the plugins directory (read-only listings, `busbar --list-plugins` and
  the admin plugin listing, can still inventory it), and a config that references a plugin that is
  not available refuses boot
  (`crates/busbar-kernel/src/config/mod.rs`, `crates/busbar/src/root/boot.rs`).
- **Authenticated provenance.** Busbar releases verify through the embedded root, a root-signed
  keys document and delegated release signatures. Configured publisher keys authenticate only
  the exact plugin names the operator permits. Multiple keys allow overlap, and explicit revoked
  keys cannot admit code. `allow_untrusted`, default false, permits unsigned or unknown-publisher
  code with an unverified audit/admin verdict. Invalid known-publisher signatures, altered bytes,
  out-of-scope names and authenticated revocations are hard refusals regardless of that flag
  (`crates/plugin-loader/src/sign.rs`). Signature provenance grants no runtime egress privilege.
- **Version floors.** `plugins.min_versions` requires trusted proof at or above an explicit floor.
  Every trusted publisher, configured ones as well as Busbar, also gets an automatic per-name
  high-water mark: an older validly signed release of a plugin this deployment has loaded is
  refused, and only the audited `plugins/rollback` pin admits it, for that name only, without
  lowering the persisted floor (`crates/busbar-artifact-verifier/src/sign.rs`,
  `crates/busbar-kernel/src/persistence/plugin_floor.rs`). An `allow_untrusted` load proves no
  version and carries no automatic floor. The persisted floor inherits Store durability.
  Admission, key lifecycle, rollback and runtime permissions are publisher-neutral: a configured
  publisher's verified plugin is treated exactly as a Busbar package.
- **Root lifecycle.** Multiple named roots are accepted through build-time `BUSBAR_RELEASE_PUBKEY`.
  A root-signed keys document can rotate or revoke delegated release signers; it cannot install
  or revoke an embedded engine root. Root replacement needs an authenticated engine update.
  The old / overlapping / new-root build sequence and compromise recovery are described in
  [release trust](docs/design/release-trust.md#5-root-rotation). One-of-N overlap is not a
  multi-party threshold guarantee or recovery from a compromised old root.
- **The verified bytes are the bytes that run.** The loader stages only the verified bytes, in a
  sealed `memfd` on Linux or a freshly created owner-only file elsewhere (and on Linux if `memfd`
  fails): on unix a 0600 file made read-only before the load, in a 0700 directory; on Windows an
  exclusively created file pinned read-only, in a directory that takes its parent's access rights
  (there is no 0600 equivalent),
  and never loads a pre-existing file (`crates/plugin-loader/src/stage.rs`).
- **Strict ABI admission.** A plugin built for a newer interface than the engine's, or for another
  major version, is refused; one built for an earlier minor version or revision that this release
  still supports is accepted, and is never sent what it does not know; a
  1.5.5 JSON-contract plugin is refused with a message naming the rebuild. The door's magic, version,
  table slot count and size are checked before any call (`crates/plugin-loader/src/admit.rs`).
- **Plugin fetch** (`plugins.fetch`) runs only when plugins are enabled, never under `--validate`;
  it requires https on every host, refuses redirects and metadata hosts, caps the download, checks
  an optional sha256 pin before writing, and the result still passes the signature check above
  (`crates/plugin-loader/src/fetch.rs`).
- **Plane isolation on nested calls.** A plane cannot reach another plane's routes by nesting,
  not even an unauthenticated one: a nested unit is served only on a route its own plane instance
  claims. A cross-plane nest is refused before anything runs or is charged, logged as BUSBAR-7113
  and audited as `nest_refused`. Only an operator `child_dispatch` grant crosses planes, confined
  to the grant's plane, operation, target and member (`crates/busbar/src/root/native_nests.rs`).

**Limits:** compiled-in plugins are not signature-checked; they are first party by the choice of
whoever built the binary. Panics are caught at the boundary only for plugins built with the SDK's
door macros (`kind!` and `plugin!`, whose every entry shim catches a panic as FAULT:
`crates/busbar-ffi/src/shim.rs`); the host cannot enforce that on a
hand-built library. "Plugins reach the network only through the kernel's connector" is the SDK's
design and is not enforced: the build-time gate on this project's plugins
(`busbar-ci-checks plugin-rules`) keeps engine crates other than the SDK, and undeclared file
access, out of a plugin,
but not sockets, and at runtime native code can open its own sockets and files. There is no sandbox
or process isolation for plugins in 1.6.0.

### T10: Credential custody in plugins (boundary 6)
A plugin that authenticates to something (a store, an identity provider, a webhook, a provider)
needs a credential, and a plugin may be code someone else wrote. **Mitigation in this tree:** a
setting a plugin declares secret is taken out of its settings and handed to the plugin's `open` call
as bytes that are wiped after the call (`crates/plugin-loader/src/boot.rs`); a settings value that
fails to decode is reported without quoting it. A central canary harness measures where a canary
credential crosses the ABI (`dist/default/tests/abi_crossings.rs`).

**At-rest protection is implemented separately from plugin isolation.** Newly minted
recoverable credentials are sealed before they are written to the configured store; a missing
at-rest key refuses the mint. The implementation retains a legacy plaintext read path (on a node
without `auth.signing_key`, and on a keyed node until its boot re-seal pass completes; see Assets),
so operators must account for pre-existing rows and backups when reviewing exposure.

**Native plugins remain trusted code.** Credential handles, redacted diagnostics, controlled
ABI projections and wiped temporary buffers reduce accidental exposure; they do not isolate
code sharing Busbar's address space. A malicious native plugin can access process memory,
environment variables and files. Signing establishes the publisher and artifact integrity,
not a sandbox. Apply T9's publisher admission controls and protect the host and its key material.

### T11: Tool and agent rug-pull (boundary 2; MCP and A2A planes)
A tool server or agent that changes the tool description, argument schema or card an operator
approved could redirect the model. **Mitigation:** verify-on-call. Before a `tools/call` or an agent
delegation is dispatched, the plane re-fetches the upstream's tool list or card when its last fetch
is older than `verify_ttl` / `reverify_ttl` (default 5 s), records what it saw on the kernel's trust
book, and the kernel decides: a first sighting is refused until approved on `/admin/trust`, a changed
fingerprint is quarantined, and a fetch that fails serves nothing
(`crates/busbar-kernel/src/trust/book.rs`, `judge`; `busbar-plane-mcp`, `tool_door.rs`,
`verify_on_call`; `busbar-plane-a2a`, `agent_door.rs`, `verify_agent_on_call`). A change made within
`verify_ttl` / `reverify_ttl` of the last check can be served; 5 seconds is the default and the
operator can set it longer. A stdio tool server is checked on every call. An AG-UI agent has no
card, so nothing is re-fetched for it; it is trusted by its pinned connection and its approval in
the configuration. An item digest in the configuration (`trust.<section>.<name>.items`) counts as an
approval at first sight if it matches; a `fingerprint` there does not. A clock that moved
backwards counts as stale (`crates/busbar-kernel/src/trust/reverify.rs`). An A2A registration with
`pin.mechanism: unpinned` has no authenticity root and cannot be approved. See
[Tool and agent trust](https://getbusbar.com/docs/tool-and-agent-trust/).

**Limits:** verification checks the advertised surface, not what the upstream does when called. The
MCP plane coalesces concurrent tool-list refreshes per server and catalogue generation within the process. This does not coordinate refreshes across nodes or detect malicious behavior hidden behind an unchanged advertised definition.

### T12: Audit-chain tampering and loss (boundary 5, store)
**Mechanism:** current runtime audit lines are hash-linked (`audit.link_line.v1`), with asynchronous signed
page stamps covering ranges. A link line has no individual signature; linked, staged, Store-applied
and stamp-covered are different states (`crates/busbar-kernel-audit/src/link.rs`, `stamp.rs`,
`crates/busbar/src/root/durability/audit.rs`, `notary.rs`). Older signed formats remain distinct.
The [link and stamp format](docs/audit-link-v1.md) describes the wire representation.
The notary's existence does not prove an outstanding tail has been signed or persisted.

**Limits:** the configured Store owns persistence. An ephemeral Store cannot retain the chain or
its keyset across restart. Store/journal verification and signature coverage are separate checks;
an audit read alone is not proof of complete signed coverage. Current read and recovery paths are
in `crates/busbar/src/root/durability/audit.rs`, `audit_page.rs` and `store_identity.rs`.
An attacker controlling both the signing authority and the chain can re-sign history; an
independent retained anchor is necessary to detect wholesale replacement.

**Durability and sealing:** durable audit is confirmed through Store confirmation: an operation
whose audit record the Store has not confirmed is not reported as durably audited, and retained
reads and external verification cover failures and shutdown. Production seals live and final
pages under a per-boot key that the delegated audit certificate binds
(`crates/busbar/src/root/keyset.rs`); the deployment key signs only Bootstrap work. The
certificate binds the containing node, chain sequence and predecessor; verifiers derive those
values from the containing record, never from a caller-supplied claim. Its signature domain is
`busbar.audit.notary_delegation.v1`, record digest domain `busbar.audit.notary_delegation.record.v1`, and
journal tag `audit.notary_delegation.v1`; existing `audit.link_line.v1` unit bytes stay unchanged. The certificate
authorizes audit sealing only; it grants neither plugin admission nor TLS identity.

### T13: Transport downgrade or false TLS assurance (boundaries 1–4, 6)
**Mechanism:** core owns connection security. Need OPEN, STARTTLS and FETCH use a core-held
acceptance policy before pool reuse and DNS (`crates/busbar-core-connector/src/need/policy.rs`).
The instance's `insecure_transport` object accepts `plaintext`, `unverified_tls` or both and
requires a printable reason (`crates/busbar-kernel/src/config/min3.rs`). Neither a plugin kind
nor a loopback/Unix destination is an automatic exemption in this gate. Signature trust is
independent of transport policy.

**Limits:** the gate judges acceptance; it does not inspect a plugin's own sockets (see T9). A pin
on an `outbound.tls.destinations` entry is layered over chain/name verification; with
`verify: pin` the peer is verified by its pinned key alone (`PinnedKeyVerifier`,
`crates/busbar-core-connector/src/tls/client.rs`), as it is for an instance that accepts
`unverified_tls` where a matching entry has a pin; without a pin, `unverified_tls` accepts any
certificate. The listener TLS seam refuses a binding with no
TLS config (`crates/busbar-core-connector/src/off_path/tls.rs`, `prepare`); a root listener serves
plaintext only on its `listen_insecure_transport` / `admin_listen_insecure_transport` acceptance,
or when bound to loopback alone, which the boot warns about
(`crates/busbar-kernel/src/config/listener_acceptance.rs`). A TLS-capable
adapter, valid TLS config and a crypto backend are not evidence that a live socket performed
the required handshake.

**Default:** every kind verifies the peer's certificate on outbound TLS by default, on dials,
STARTTLS, pool reuse and failure paths. Where verified TLS is impossible, acceptance is explicit
and scoped to the instance, through `insecure_transport`. Each acceptance is audited once per instance
when a configuration is applied (boot and reload, `config/min3.rs` `announce_instances`); a plaintext native
dial that carries a credential is audited per connection (`native_conns.rs`, `credential_in_clear_audited`);
every other admission is counted in `busbar_insecure_transport_admitted_total` (`need.rs`), not audited. A listener verifies a client
certificate only where `client_ca` is set; a root listener bound to loopback alone serves plaintext
without an acceptance, with a boot warning. The 1.5.5 upgrade writes plaintext acceptances for
listeners and provider connections that 1.5.5 served in the clear, and reports each. Upstream TLS
does not check certificate revocation. WebRTC datagrams (DTLS) are verified against the certificate
fingerprint stated in the session's signalling, not against a CA. The pin-only option
(`verify: pin`) verifies a
peer by its key pin alone, for peers without a chain to a trust anchor.

## Explicitly out of scope

- The security of the **upstream providers**, tool servers and agents themselves, and what an
  approved tool or agent does when called.
- **Host / OS / kernel** compromise of the machine Busbar runs on, and an attacker who controls the
  configured store.
- Operators who deliberately configure Busbar insecurely (`admin_require_mtls: false` on an exposed
  admin listener, an empty auth chain in production,
  `allow_untrusted`): documented foot-guns behind explicit settings, warned at
  boot.
- Physical access and side channels beyond the constant-time comparisons noted above.
- A malicious plugin reading a credential out of Busbar's own process memory (T10's accepted
  residual; T9's controls decide which plugins load), and any plugin the operator chose to compile
  in or trust.
- Outside the credential chip's custody in 1.6.0: HashiCorp Vault raw-stream and transit use, SRTP
  keying material, and the Busbar release signing key.

## Validation

Unit, integration and plugin conformance suites provide evidence only for their exact assertions,
source revisions and executed configurations. A skipped pipeline, a test definition or an approved
design is not a passing result. Release qualification pins the assembled engine, SDK, plugins,
backend configuration and published artifacts. Boundary or mitigation changes must update this document and the relevant CI evidence.
