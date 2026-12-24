# Plugins

Busbar ships as one small self-contained binary, no runtime, no interpreter, no sidecar (see the
image-size badge on the repo), with nothing compiled in that you did not ask for: no database drivers built in
(add the store you need as a signed plugin). The default deploy needs no plugins at all.
When you do need more, a durable store, a secret backend, auth or hook modules, you add exactly that
capability as a signed plugin tarball dropped into a directory. Lightweight by default, extend when
needed.

A plugin is a plugin. There are seven plugin kinds: **store, secret, auth, hook, export, plane and
transport**. They share ONE artifact format, ONE trust model, ONE loader, and ONE inventory
(`busbar --list-plugins`). The manifest `kind` field is the only discriminator; it selects which
kind's interface the plugin answers and which part of Busbar consumes it. (Planes are the plugins that
bring their own config sections: the model, MCP, A2A, streaming and decisions planes. Transports frame
a protocol, such as HTTP, gRPC, WebSocket or WebRTC, over bytes that core's carriers move; TCP, unix
sockets, UDP and a started program's stdio are core's carriers, never plugins.)

**Plugins speak the memory ABI only** (since 1.6.0). Every kind has one ABI, and all seven share one
interface: a plugin exports ONE symbol, `busbar_plugin`, which returns its header and a table of typed
slots passed as bytes in memory. There is no JSON call contract and no separate "hot" and "cold" lane any
more. **A compiled-in plugin is a dropped-in plugin:** a compiled-in plugin registers the same header and is
called through the same table, and the same checks run on both, so a build that links a plugin in and
a tarball that is dropped into the plugins directory are indistinguishable to Busbar. The `memory`
store is such a plugin, linked into the default distribution. The plugin-boundary `unsafe` is in `busbar-ffi`
(every `unsafe` site is registered in `unsafe.yaml`). For plugin authors, [Rebuilding a plugin against the
1.6.0 SDK](migration-1.6.md#plugin-authors-rebuild-against-the-160-sdk) is the build guide.

**A plugin built against an earlier SDK does not load.** Boot refuses it with a message naming
the rebuild against the 1.6.0 SDK. See [Plugins and
1.6.0](#plugins-and-160).

- [What makes it a plugin](#what-makes-it-a-plugin)
- [The artifact](#the-artifact)
- [Enabling plugins](#enabling-plugins)
- [Building a store plugin](#building-a-store-plugin)
- [Secret plugins (`kind: secret`)](#secret-plugins-kind-secret)
- [Auth plugins (`kind: auth`)](#auth-plugins-kind-auth)
- [Hook plugins (`kind: hook`)](#hook-plugins-kind-hook)
- [Signing and packaging](#signing-and-packaging)
- [Fail-closed loading](#fail-closed-loading)
- [How plugins are secured](#how-plugins-are-secured)
- [Inspecting and validating](#inspecting-and-validating)

## What makes it a plugin

"A plugin is a plugin" above is a design rule: **anything busbar calls a plugin must survive being made downloadable-only.** If it
shipped uninstalled tomorrow, core would still have to work: boot, serve, and answer. If core stops
working, then core assumed it always had that module, and that module is not a plugin; it is part of
the engine wearing a plugin's name.

The build shape follows it: `crates/busbar` is the core binary with no plugin linked, and the default
distribution (`dist/default`) links its plugins (among them the memory store, the env and file secrets, the five
planes, the HTTP and WebRTC transports and the first-party auth modules) through the same admission
path a dropped-in tarball takes. Core names no plugin.

What is *not* a violation: a config that names a plugin the binary does not have. That is a loud,
fail-closed boot error, and it is the compliance-by-compilation guarantee working as designed.
An `auth.admin_auth` entry naming an auth module the binary does not have
refuses to boot rather than silently disabling the admin API.

## The artifact

One plugin is one `.tar.gz` per (plugin, target) containing exactly two members:

- the cdylib (`.so` / `.dylib` / `.dll`) exporting `busbar_plugin`, the memory ABI for its `kind`;
- `manifest.json`, the signed manifest.

```json
{
  "name": "acme-store-example",
  "alias": "example",
  "kind": "store",
  "version": "1.6.0",
  "publisher": "acme",
  "abi_version": 3,
  "sha256": "<64-hex sha256 of the cdylib bytes>",
  "signature": "<128-hex ed25519 signature over the canonical manifest>",
  "description": "example store plugin",
  "homepage": "",
  "license": "Apache-2.0"
}
```

`host` (optional, absent above) declares the product this manifest was packaged for, such as
`busbar` for the engine or `busbar-ui` for a sibling product. An omitted `host` passes the host
identity check for any caller, preserving compatibility with manifests packed before this field
existed.
`busbar` and a sibling product like `busbar-ui` deliberately reuse this exact manifest/signing/ABI
machinery, and their plugin `kind` strings overlap by name (`store`, `auth`, `secret`) even though
the payload contracts are incompatible. A busbar-ui `store` plugin persists tenants/deployments,
an engine `store` plugin persists keys/denylists. A declared `host` is covered by the manifest
signature. The loader rejects an explicit host mismatch during structural validation, before
applying signature and trust policy.

The signature covers every field except `signature` itself (deterministic sorted-key JSON), and
`sha256` pins the manifest to the exact library bytes, so neither the manifest nor the library can
be altered or swapped independently. Identity comes from the signed manifest, never the filename:
you can name the tarball anything.

> **Cross-language verifiers: the signature is over a canonical *re-serialization*, not the
> manifest member's raw bytes as they appear in the tarball.** This works transparently as long as
> your verifier's JSON serializer escapes identically to Rust's `serde_json`, which is not the
> default in every language. The failure mode is dangerous: every manifest verifies correctly
> until one field happens to contain a character your serializer escapes differently, then
> signature verification fails with no indication that character encoding is the cause. If you are
> writing a non-Rust verifier (Go, Python, TypeScript, ...) that re-encodes the parsed manifest
> struct before hashing/verifying, you MUST reproduce `serde_json`'s exact escaping, specifically:
>
> - `<`, `>`, `&`: some JSON encoders (e.g. Go's `encoding/json` by default) escape these; `serde_json` does not.
> - U+2028 (LINE SEPARATOR), U+2029 (PARAGRAPH SEPARATOR): some encoders always escape these; `serde_json` does not.
> - `0x08` (backspace), `0x0C` (form feed): `serde_json` writes `\b` / `\f`; some encoders write `` / ``.
>
> The simplest way to avoid this class of bug entirely: canonicalize from the manifest member's
> **raw bytes as they appear in the tarball**, rather than parsing and re-serializing. A sibling
> product (busbar-ui) does exactly this, and its own test fixtures deliberately include an `&`,
> `<`, and `>` in a URL field to keep the case covered.

`name` is the canonical identity (`[a-z0-9-]+`, e.g. `acme-store-example`); `alias` is the short
config name (`example`). `store.module:` accepts either. `kind` is one of the seven plugin kinds:
`store`, `secret`, `auth`, `hook`, `export`, `plane` or `transport`.

Use SemVer 2.0 for published plugin versions, such as `1.6.0` or `1.6.0-rc.1`. For compatibility,
the manifest version check requires exactly three dot-separated, nonempty components of ASCII
digits before the first `-` or `+`, if present. It accepts leading zeros and leaves the suffix
unchecked.

For a native plugin, the manifest version must exactly match the version in the image's stamp.
The stamp additionally limits the entire version, including any suffix, to 32 ASCII bytes from
`[0-9A-Za-z.+-]`.

`abi_version` declares which version of its kind's memory ABI the cdylib was built against. It is
set **per kind**: store `3`, secret `2`, auth `3`, hook `2`, export `3`, plane `1`, transport `1`
(`busbar_plugin_sdk::versions` is authoritative), and must equal the kind version in the library's
stamp. The core contract has its own version too (`2`), stamped in every image. The loader admits a
library only when, for core and its kind, the first number equals this engine's and the second is not
above it; anything else is refused at boot, naming the plugin, rather than mis-called.

### Plugins and 1.6.0

**A plugin built against an earlier SDK no longer loads.** Boot refuses it with a message naming
the rebuild against the 1.6.0 SDK, and `busbar --validate` reports it without opening the library.
A third-party plugin is rebuilt against the 1.6.0 SDK; install rebuilt releases before upgrading,
and raise any `plugins.min_versions` floor to match. Your data carries over: a rebuilt store plugin
opens its own database and upgrades its own data during initialization. Build steps are in [Rebuilding a
plugin against the 1.6.0 SDK](migration-1.6.md#plugin-authors-rebuild-against-the-160-sdk).

## Enabling plugins

Plugins are OFF by default. The top-level `plugins:` block is the whole configuration surface:

```yaml
plugins:
  enabled: true          # master switch, default false: off = nothing in the dir ever loads
  dir: plugins           # where the tarballs live
  trust:
    publishers:          # scoped third-party authorities; Busbar's roots are embedded
      - name: acme
        plugins: [acme-store-dynamo]
        keys:
          - public_key: "<64-hex ed25519 public key>"
            revoked: false
    allow_untrusted: false
  min_versions:
    acme-store-dynamo: "2.0.0"

store:
  module: <store-plugin>  # alias or canonical name, resolved against the signed manifests
  settings: { }           # the plugin's own settings; see the plugin's documentation
```

With `enabled: false` (or the block absent) a tarball in the directory is inert: Busbar does not
read it, and referencing a plugin store (`store.module: <store-plugin>`) fails boot with an error naming
`plugins.enabled`. See [configuration.md](configuration.md#plugins) for the field reference.

Verified Busbar releases and valid signatures from configured publishers admit automatically.
A configured publisher can sign only the exact canonical names in its `plugins` list; aliases do
not expand that scope. Add a replacement key alongside the old key to overlap a rotation, then
mark the old key `revoked: true` after deploying replacement artifacts. A revoked key never
admits an artifact. Duplicate publisher identities or public keys and empty scopes are refused.

`allow_untrusted: true` permits unsigned or unknown-publisher code, recorded as unverified in
audit and administration. It never permits an invalid signature from a configured publisher,
an invalid Busbar seal, an altered library, an out-of-scope name, a revoked key, an incompatible
ABI or a trusted version-floor failure. Signature trust establishes provenance, not extra runtime
permissions. Disabling dynamic plugins does not disable linked built-ins.

## Building a store plugin

A store plugin implements the `busbar_plugin_sdk::Store` kind trait (store contract 3). Core prepares
reads, scans and atomic commits; the plugin translates those operations into its database's
native requests. Accounting arithmetic, credential rules and plane relationships remain in core.
The backend also provides its clock and native bootstrap/inspection operations for automatic
startup migration.

A store's declared output size (its describe `max_out`) is also the largest commit request core sends it:
core cuts its journal commits to fit it. Whatever a store declares, core sends no request over 1 MiB and takes no
answer over 4 MiB. Declare at least 256 KiB, room for the fixed parts of a commit plus one
record of the largest money record core writes. A store that declares less is refused before its open or migration
at boot ("native journal admission refused: CommitBoundTooSmall"), instead of refusing every record later. The
store plugins this release ships declare 16 MiB.

The glue is `plugin!(Store, <Type>)` in the logic crate and `export!` in the cdylib crate, tested with
`busbar-plugin-test`'s store suite. See [Rebuilding a plugin against the 1.6.0 SDK](migration-1.6.md#one-header-one-symbol).

Build per target:

```sh
cargo build --release -p my-store-plugin                      # host target
cargo build --release -p my-store-plugin --target aarch64-unknown-linux-gnu
```

## Secret plugins (`kind: secret`)

Every secret value in the config (provider `api_key`, `auth.signing_key`, the admin token, each
TLS `cert`/`key`/`client_ca`) is a secret **reference**, not a literal. Core declares no secret
source of its own: every reference resolves through an admitted `kind: secret` plugin, whether it
reads an environment variable, a file, a secret manager. A reference is written in
one of two forms: the canonical `{ module: <secret-plugin>, settings: {...} }`, or a shorthand
(such as `{ env: VAR }` or `{ file: /path }`) that an admitted `kind: secret` plugin declares. A
shorthand no admitted plugin declares is refused, naming the word. `busbar --list-plugins` shows
which plugins were admitted. Secret plugins go through the same signed-plugin trust pipeline as
every other kind.

Which shorthand a document may use is decided per read, by that document's own `plugins:` block:
a word counts when a `kind: secret` plugin that block admits (linked, or dropped into its
`plugins.dir` and passing the same trust, floor and conflict checks the registry build applies)
declares it. Boot, `--validate`, standalone `busbar-migrate`, a config reload and the startup upgrade each
judge their own document this way; none reads the words an earlier generation admitted. So a
secret plugin dropped in after start serves its shorthand on the next `POST config/reload`, and a
reload that removes a plugin whose word the document still uses is refused (the running
generation keeps serving). A refused word is followed by one line per `kind: secret | plane |
auth` file the read did not admit, naming the file and why. `plugins.fetch` entries are not
shorthand: `{ env: NAME }` there is the fetch list's own form. A plugin that arrives only through
`plugins.fetch` cannot declare a shorthand for the start that first fetches it, because the boot
fetch runs after the configuration is read: pre-seed `plugins.dir`, or write the canonical form
for that first start. The refusal names each `plugins.fetch` file not yet in `plugins.dir`.

Plane sections and outbound auth styles are process-lifetime: their code is bound once, at start.
A read lets one count only if its module was registered at start and the read's `plugins:` block
still admits it. A plane or auth plugin dropped in after start needs a restart; a running one whose
file is removed, or that the block no longer admits, is refused where the configuration uses it
(the running generation keeps serving); a running one whose file was replaced in place keeps
serving under the running image and is listed in `reload_to_apply`. A stored definition (an
identity provider, an exporter) whose shorthand the read no longer admits refuses the reload
instead of being skipped. If a word, section or style the configuration uses is declared
differently by what admission admits than by the read (the directory changed in between), by the
Store's plugin version pins at boot, or would be at the next start after a rollback pin, busbar
refuses with BUSBAR-3170 and names both owners; a version change with an equal declaration never
refuses.

A secret plugin implements the `busbar_plugin_sdk::Secret` kind trait (secret contract 2). Per-reference settings describe the requested secret; instance settings
configure the backend. Use the shared credential SDK for guarded response bodies, selected JSON
values and opaque held results. Readable secret bytes must not escape into logs, persisted
configuration or unrelated plugin state. An unresolved reference fails boot or config apply.

Reference it from any secret field, for example a provider credential pulled from a secret backend:

```yaml
providers:
  openai:
    api_key: { module: <secret-plugin>, settings: { ... } }   # per-reference settings are defined by the plugin
```

The MODULE's own open-time config (backend address and credentials) is delivered by a top-level `secrets:`
entry, whose `module:` names the plugin (the instance key may match it), exactly as `store.settings` carries a store plugin's `open()`
config:

```yaml
secrets:
  <secret-plugin>:
    module: <secret-plugin>   # names the secret plugin this instance opens (the upgrade writes it from a 1.5.5 module-keyed key)
    settings: { }   # the plugin's own open-time settings; see the plugin's documentation
```

> **Not the built-in `keys` identity provider.** A `kind: secret` plugin resolves *config secret
> references* (fetching key material from a backend). The built-in `keys` module in `auth.chain`
> is data-plane **virtual-key auth**. It verifies the Busbar-signed caller tokens minted through
> the Admin API. Different layers: one supplies secret VALUES to the config, the other
> AUTHENTICATES callers. See [configuration.md → environment interpolation](configuration.md#environment-interpolation)
> for the secret-reference shape (`{ env: VAR }` / `{ file: /path }` / `{ module: <secret-plugin>, settings: {...} }`)
> and [configuration.md → `auth`](configuration.md#auth) for the `keys` module.

## Auth plugins (`kind: auth`)

An auth plugin implements the `busbar_plugin_sdk::Auth` kind trait (auth contract 3). Its methods
are `verify` (inbound verification), `verify_io` (inbound verification that needs I/O), `login`
(hosted login), `outbound` (outbound credential preparation), `refresh`, `serve` (public routes) and
`frame` (per-message wrapping of a held stream for a `STYLE_FRAME` style); the plugin declares the ones
it implements (`M_VERIFY`, `M_VERIFY_IO`, `M_LOGIN`, `M_OUTBOUND`, `M_REFRESH`, `M_SERVE`, `M_FRAME`)
and the others answer unsupported. Core
retains the policy decisions and credential authority. See [SDK authoring](migration-1.6.md#plugin-authors-rebuild-against-the-160-sdk).

Core may reuse a `verify` identity for the same caller for `F_CACHE_S` seconds
(`auth.verdict_cache.default_ttl_s` when unstated), never past `auth.verdict_cache.max_ttl_s`, the credential's
stated expiry or its stated standing. The same caller means the same values in every header the plugin declares
(`D_CARRIER`), the same method, path, authority, query, cookies and client certificate, and the same peer
address. A request without a declared credential header is always verified, and so is every request to a plugin
that looks up issued credentials. A plugin that declares a credential header but not `FB_NEEDS_BODY` or
`FB_NEEDS_BODY_HASH` is handed only its declared headers and the cookie lines when it verifies a caller, and no body,
so it declares every header it reads. A declared header counts as a credential: it is not sent upstream, and a
request that carries it is not admitted as anonymous. `F_CACHE_S` 0 keeps an identity to its own request. A refusal
is never stored, but requests that overlap and match in all of the above can share one.

An identity provider returns **identity only**: who the caller is (`id` + `roles`). Policy (which
pools, which group's limits, which admin scope) is resolved by Busbar from
`auth.role_bindings.<provider>` and capped by that provider's `max_admin_scope`, never asserted by
the plugin. `<provider>` is the NAME you chose in the top-level `identity-providers:`
map (the definition key you also write in `auth.chain:`), which is what lets one plugin back two
providers with independent bindings and ceilings.

Like every configured plugin, an auth plugin that cannot load is a hard error and never silently
degrades. See [Fail-closed loading](#fail-closed-loading), below.

See [configuration.md](configuration.md#identity-provider-plugins) for how an auth plugin is named in
`auth.chain` and given `settings:`; each plugin's own documentation lists its settings.

### Login-capable auth plugins

The auth ABI includes `M_LOGIN` and the `login` steps `LOGIN_BEGIN`, `LOGIN_COMPLETE` and
`LOGIN_CREDENTIAL`. A native auth plugin that declares login serves hosted sign-in at
`/auth/token` when its provider has a `browser_login` block. The `GET /auth/token` page shows a
button for each such provider:

- **GitHub and OIDC sign in by redirect.** Busbar sends the browser to the identity provider,
  which returns it to `<public_url>/auth/token`. Busbar creates the state and nonce and checks the
  state before the plugin is called; the plugin checks the nonce against the identity provider's
  answer. Busbar accepts each sign-in once and sends the browser only to the origin of the authorization
  endpoint the provider's settings name: `authorize_base`, `authorization_endpoint` or `authorize_url`
  (`http` only on a loopback host: 127.0.0.0/8, `::1`, `localhost`); no other setting qualifies, an OIDC issuer included, so an OIDC
  provider names its `authorization_endpoint`. An authorization URL the
  plugin answers on any other origin is refused (502) and audited. A redirect provider whose
  settings name no authorization endpoint is left unserved (BUSBAR-3177, a warning): its button is
  not shown and the other logins serve. Redirect sign-in starts draw from the
  same per-source budget as credential form submissions,
  the built-in per-source budget (30 a minute) across both (429 past it).
- **LDAP signs in through a credential form.** Busbar serves a username and password form and
  forwards only those two fields to the plugin. The [login attempt limits](configuration.md#login-attempt-limits)
  apply. A plaintext `ldap://` directory is refused (BUSBAR-3160) unless the instance declares
  `insecure_transport: { accept: plaintext, reason: "..." }`, and an unknown user and a wrong password
  get the same answer.

Hosted sign-in needs top-level `public_url` set to an absolute `https` URL (`http` only for a
loopback host) with no user info, and an `auth.signing_key`; startup and reload are refused without
either. A provider with `browser_login` whose plugin declares no login is refused at startup and reload,
with a message naming `identity-providers.<name>.browser_login`. A redirect provider whose settings
name no authorization endpoint does not refuse startup or reload: that one login is left unserved,
with a warning naming it (BUSBAR-3177), also printed by `--validate`. The signed-in identity is mapped through
`auth.role_bindings` like any other; Busbar applies its own mint policy and issues the key.

For inbound identity verification only, configure a plugin that declares `M_VERIFY` and omit
`browser_login`. A bearer-token verifier in `auth.chain` can also verify a token for
`POST /auth/token`.
[Token exchange](token-exchange.md)

## What a plugin reports back

Observations cross the validated ABI under the current call's host-issued identity. A plugin
reports its declared metrics and diagnostics through its kind-bound SDK. Core validates the
series, labels and bounded retained storage before exposing an observation. Plugins do not
mutate a shared recorder or create another instance's identity.

## Network reach in 1.6.0

A plugin reaches the network only through core. It asks core to open a connection, upgrade one to
TLS in place (STARTTLS), or fetch over HTTP, and core runs the egress guard, the TLS policy and the
dial itself. That covers most databases, directories and HTTP APIs. Four things that some
enterprise protocols need are **not** provided in 1.6.0:

- **DNS SRV or TXT lookups.** Core resolves only the A/AAAA records of the host it is asked to
  dial, as part of the egress check. A plugin cannot discover servers from SRV or TXT records.
- **TLS channel-binding data.** A plugin cannot read `tls-exporter` or `tls-server-end-point`
  from a TLS connection, so it cannot offer LDAP channel binding or SCRAM-PLUS.
- **TLS framed inside the plugin's protocol.** STARTTLS upgrades the whole connection after a
  protocol exchange. Core cannot carry a TLS handshake whose records are wrapped in the plugin's
  own packets, as TDS 7.x does during PRELOGIN.
- **Kerberos / GSSAPI.** Core does not hold a keytab or ticket for a plugin or produce GSSAPI
  tokens.

For the enterprise plugins this means:

| Plugin | 1.6.0 limit |
|---|---|
| Microsoft SQL Server Store | Strict TDS 8.0 (TLS before any TDS traffic) only: SQL Server 2022 or later on Windows, SQL Server 2025 or later on Linux, and Azure SQL Database. SQL Server 2016 to 2019, and other servers that need TDS 7.x PRELOGIN encryption, are not supported. |
| Active Directory auth | LDAP simple bind only, over LDAPS or StartTLS. No Kerberos/GSSAPI bind, no LDAP channel binding, and no domain-controller discovery through DNS: name the domain controllers explicitly. |
| MongoDB Store | A seed list only (`mongodb://host1,host2,...`). `mongodb+srv://` is refused because it needs SRV and TXT lookups. No SCRAM-PLUS. |

These are product limits, not configuration options: there is no setting that turns them on. 1.6.0 declines all four.

### An open request body on a held stream (plane record `UP_OPEN`, 0x0178)

A plane that holds a message session can ask core to keep the far end's request body open: it writes the
empty record `UP_OPEN` (0x0178) in exchange 0's `upstream` answer, on a far end whose carrier has no
messages of its own (not a WebSocket far end). Anywhere else the record is a fault (BadRecords). Core then
sends the request head with no body length (no `content-length`), the answer's opening `UP_BODY` as the
body's first bytes without its end, and each later `UP_MSG` as more of the body (HTTP/2 DATA frames), in
order. The body rides only a session that multiplexes (HTTP/2); on HTTP/1.1 the attempt fails before a
request byte is sent and the walk moves on.

**Only `UP_END` ends cleanly.** `UP_END` alone gives the body its end (END_STREAM). `UP_CUT`, a FINISH
without `UP_END`, the caller going away, an error, and every budget, ceiling or drain-window cut reset the
stream (RST_STREAM) and never end it, even when the far end has already finished its answer. A plane that
wants the far end to see a complete body must write `UP_END`.

### An origin-relative target (plane record `UP_ORIGIN_PATH`, 0x0205, plane revision 2)

An exchange's path normally joins under the member's configured url: a member at `https://h/mcp` and a
path `/x` is `https://h/mcp/x`. A far end may instead name an address on its own origin (an MCP
`2024-11-05` HTTP+SSE server's `endpoint` event names `/messages?sessionId=...`). A plane built at plane
revision 2 states that by writing the empty record `UP_ORIGIN_PATH` (0x0205) right after the exchange's
`H_PATH`: core then sends it to the member's origin (`https://h/messages?sessionId=...`), with the member's
own credential, and to nothing else. The path must be path-absolute and plain: no scheme, no authority, no
`//`, no `.` or `..` segment (spelled or percent-encoded), no `..` anywhere, no encoded `/` or `\`, no
backslash, no fragment, printable ASCII only (`busbar_plugin_sdk::plane::origin_path_ok`). Any other path
with the record, the record anywhere but right after its path, twice, or with a body is a fault
(BadRecords). It is an added item: a plane built at revision 1 keeps loading and never states it.

### A provider constraint on the walk (plane want `W_PROVIDER`, 0x10A, plane revision 3)

A request may name the configured provider it is for: the LLM plane's ad-hoc route
`/{provider}/{model}/v1/messages` does. A plane built at plane revision 3 states that word after its
`FORWARD` as the want `W_PROVIDER` (`FACT_TEXT`), once. It is a member-selection constraint: core walks only
the members whose configured provider (their `providers:` entry; a registration is its own) is exactly that
text, on every pick, retry and fallback, and the route's hooks are shown only those. When no member of the
walk's member set is served by it, the request is refused before any member is picked or dialled: 404
`no_destination` (`R_NOT_FOUND` to the plane, which renders it in its own words), audited once as
`provider_unserved`. Stated twice, as a number, beside an `RV_ACCEPT`, or by a plane built below revision 3, it
is a fault (BadRecords). Absent, the walk is the one it always was.

### Connect after the member's challenge (auth `STYLE_CHALLENGE`, plane fact `F_MEMBER_REFUSAL`)

PM ABI ruling: additive. Normative core rules C1-C6 of IF §12.12 (caller connections)
and §12.18 (bindings), H-MCP-AUTHZ. **PT2b (busbar-core-tail) must carry C1-C6**: the
`busbar-plugin-test` cases `c_mcp_challenge` (core-agnostic, over the connection store) are their gate.

A member of any plane that is an OAuth protected resource can be reached with a per-caller grant the member
itself challenges for. The pieces: an auth style that states `STYLE_CALLER | STYLE_CHALLENGE` (auth revision 2;
`STYLE_CHALLENGE` without `STYLE_CALLER` is DescribeInvalid, and from an image below revision 2 it reads as not
stated), the plane fact `F_MEMBER_REFUSAL` (plane revision 4: the member's `Bearer` challenge, FACT_TEXT of at
most 1 KiB, stated beside `ATTEMPT(…, FC_AUTH)` on a member 401/403), and the BEGIN inputs `L_CHALLENGE` and
`L_PRIOR_GRANT`. Core reads only the challenge's scheme and its `error` and `scope` parameters, and never logs it.

- **C1, first contact.** The binding is `STYLE_CALLER | STYLE_CHALLENGE` and the verified caller holds no grant:
  core makes ONE uncredentialed attempt to the member (`outbound` is not called; nothing is presented). If the
  plane states `F_MEMBER_REFUSAL`, core mints the connect URL with the challenge in its row (C5) and the exchange
  fails `R_CONNECT_REQUIRED` + `RF_CONNECT_URL`. A member that answers without a challenge serves the caller
  anonymously: the attempt stands as the member's answer, and the unit's `busbar::request` summary records
  `credential=none-unchallenged`. A caller that never connects dials such a member on every call, bounded by the
  caller's own limits. Without `STYLE_CHALLENGE`, core connects before any dial, as before.
- **C2, a challenged attempt that presented a grant.** `error="insufficient_scope"` (the 403 step-up): the grant
  is KEPT and core mints a connect URL whose row carries the challenge; the callback replaces the grant
  atomically when the stepped-up one lands, and a caller who declines keeps a grant that works for everything
  else. Any other challenge (a 401, `invalid_token` or no `error`): core re-presents the grant once with a forced
  refresh (`outbound` with `min_valid_s = u32::MAX`, settled as every presentation is: a GRANT_UPDATE is stored;
  an `R_CONNECT_REQUIRED` deletes the grant and the caller is sent to connect with the challenge). A 401 again
  while that refresh stands (15 min, `REFRESHED_TTL_S`) deletes the grant through REVOKE's deletion and sends the
  caller to connect with the challenge. Core never fabricates an answer to drive `settle_outbound`.
- **C3, the cap.** Each visit of a challenged connect URL (core runs `login(Begin)` from a row that carries a
  challenge) counts one challenged re-authorization, in a core-only sealed row keyed by (plane plugin, plane
  instance, subject, upstream, SHA-256 of the sorted challenge scope set), TTL 900 s, incremented by
  compare-and-swap (`commit` + `Equals`), so the count is exact across replicas. Storing a grant never resets
  it; only its TTL or REVOKE clears it. The cap is the core constant `CHALLENGED_AUTHORIZATIONS_MAX = 3` (no
  plugin setting). At the cap the visit answers the failed page and the exchange is denied `R_DENIED`, never
  `R_CONNECT_REQUIRED`. Different scope sets count apart, so a different step-up is not locked out.
- **C4, the walk.** A challenge settles only that member's binding; the walk continues by its normal verdict.
  `R_CONNECT_REQUIRED` is answered only when the walk ends with no success and at least one challenge was
  recorded; the FIRST challenged member's URL wins. No bench is added: an attempt of a caller-mode binding is
  `CredentialOwner::Caller`, and the breaker table's owner column (`owned_fault`) never lets it bench a member.
- **C5, the connect row.** A connect row minted with a challenge is a v2 row: key `v2/<id>`, the four v1 fields,
  then a TLV tail (`tag u16 | len u32 | bytes`, big endian, unknown tags skipped; tag 1 = the challenge, tag 2
  reserved for the member index). A plain connect-required row stays v1. A replica that predates the tail never
  looks up a `v2/` key: a visit it serves finds no row, answers the expired page, and the caller retries and is
  sent a new URL (no flag day). The visit's BEGIN is handed `L_CHALLENGE` (the row's challenge) and
  `L_PRIOR_GRANT` (the caller's stored grant bytes, when core holds one); core's login row is unchanged.
- **C6.** For a binding that is not `STYLE_CALLER | STYLE_CHALLENGE`, `F_MEMBER_REFUSAL` is ignored.
- **No fact.** An uncredentialed first contact the member refuses `FC_AUTH` without an `F_MEMBER_REFUSAL` (a plane
  built below revision 4) sends the caller to connect with a plain v1 row (not counted), as before any challenge
  existed; on a presented grant such a refusal stands as the walk reads it.

## Hook plugins (`kind: hook`)

Hook plugins load over the same signed memory ABI as every other kind. They are in-process dlopen
consumers: the hook `cdylib` exports the one `busbar_plugin` symbol and the engine loads and
calls it directly. Trust is signature-based, not process-based: the manifest `kind` and the signed
Statement are cross-checked against the library at load, and the signed `needs`
field caps what grants the plugin may receive. For process isolation, a hook plugin can forward
the decision to an out-of-process sidecar; a hook is always a signed plugin.

A Rust hook implements the `busbar_plugin_sdk::Hook` kind trait (hook contract 2): `on` for a
synchronous opinion and `on_io` for one that needs host I/O, each given the decision point and a
typed view, and returning typed decisions or rewrites.

Core grants prompt/user access only when both operator configuration and the signed declaration
allow it. Core validates the returned decision and applies its policy. The plugin cannot widen
its own view or call another plugin directly.

A hook is packed and signed like any other plugin (see [Signing and packaging](#signing-and-packaging)),
with one hook-specific addition: `--needs-prompt` / `--needs-user` declare the plugin's grant intent
in the signed manifest `needs` field. The core enforces the actual projection, so a plugin can never
self-grant above what it declares.

As with every plugin kind, a configured `kind: hook` module that cannot load fails closed. See
[Fail-closed loading](#fail-closed-loading), below.

Which hook plugins exist, and any out-of-process forwarding they offer, is described in each
plugin's own documentation. See [hooks.md](hooks.md) for how hooks are wired.

The first-party hook plugins are listed in [Shipped hook plugins](hooks.md#shipped-hook-plugins):
the ordering strategies, which the default distribution links, and the guardrails plugin,
`busbar-hook-guardrails` (module `guardrails`, 1.6.0), which is dropped in. Its stages, modes and
grants are in [The guardrails plugin](hooks.md#the-guardrails-plugin-160).

## Settings schema (`settings_schema`)

Return a JSON Schema describing the plugin's `settings:` block from the native image's `describe`
entry. Use draft 2020-12 for compatibility with busbar-ui's form renderer. During
`busbar-plugin-pack pack`, the packer checks that a supplied schema is a UTF-8 JSON object or
boolean at most 256 KiB and includes it in the manifest's Statement. `GET /plugins/{file}/schema`
can serve that schema from the signed manifest without loading the plugin.

Native packing rejects the legacy `--settings-schema-file` and `--schema-derived` flags. Readers
can still fall back to a stored manifest's `settings_schema` field when its Statement supplies
no schema. A stored `schema_derived: true` records the original packer's self-attested claim
that the schema came from the same Rust settings type used by `open()`.

### Integer tokens and the Busbar settings profile

JSON Schema's `type: integer` describes a mathematical value: `1`, `1.0` and `1e0`
all satisfy it. Several lifecycle parsers require an integer JSON token. Their schemas declare
`"x-busbar-settings-profile": "integer-token-v1"` at the root and
`"x-busbar-integer-token": "unsigned"` or `"signed"` on the affected `type: integer`
subschema. Standard JSON Schema validators ignore these extension keywords; a standard-only
validation result is not proof that a lifecycle parser accepts the submitted bytes.

The profile evaluates `unsigned` using the native JSON value's `as_u64()` and `signed` using
`as_i64()`. Decimal and exponent representations are refused, including mathematically integral
values. The native parser also determines negative-zero handling. The standard `minimum` and
`maximum` constraints still apply; zero is accepted only when those constraints permit it.
Nullable fields may use `type: ["integer", "null"]` with the annotation on that subschema,
or place the annotation on an integer alternative. The keyword accepts null only when its own
`type` includes null. Genuine `type: number` fields and
opaque settings are unaffected. The profile does not replace lifecycle checks for relationships
between fields or deployment-wide constraints.

The canonical implementation is `crates/busbar-plugin-sdk/src/json/schema/compile.rs`. Its validator
compiles the declared profile. Tests pair the profile with the real lifecycle parser using original JSON bytes, before
any normalization.

Editors must emit canonical integer tokens and preserve their exact values. JavaScript clients
must use lossless integer parsing and serialization when values exceed `Number.MAX_SAFE_INTEGER`;
rounding a u64 into a JavaScript `Number` changes the submitted setting. Raw JSON validation must
retain the original number representation rather than normalize `1.0` or `1e0` before checking.

### `x-busbar-secret`: marking a field as a secret

`x-busbar-secret: true` on a property means the field's value is a **reference**, never a plain
value: busbar-ui composes one of

```json
{"env": "VAR_NAME"}
{"file": "/path/to/secret"}
{"module": "<secret-plugin>", "settings": {"...": "..."}}
```

(the exact shapes accepted by `SecretRef`, `busbar_contract::secret_ref`), and
busbar core resolves the reference to a plain value BEFORE the plugin's `open()` ever sees it. A
bare string in a marked field is a config-authoring error, not a valid value.

Follow these rules when authoring the schema.

- A marked field must be `type: string`, optionally with `contentEncoding: "base64"` for a binary
  secret (a private key, certificate, or keytab represented as base64/PEM text. The referenced
  source, env var or file, must ALREADY be clean UTF-8 base64/PEM text; the engine does not decode
  binary on the way through, it fails resolution on non-UTF-8 source bytes).
- A marked field must be a DIRECT member of the schema's root `properties`, never nested, and never
  inside `items`/`prefixItems`/`oneOf`/`anyOf` (busbar's `resolve_settings()` only ever resolves
  top-level fields; a nested marker would silently never resolve). When composing a schema with
  `$ref`, `$defs`, or `allOf`, keep marked fields at the root of the resulting schema. For example,
  flatten `tls: { key: String }` to the root property `tls_key`. A variable-length list of secrets
  (`upstreams: [{api_key}, ...]`) has no supported shape in v1. Collapse it into one root secret
  reference whose resolved value is a blob the plugin parses itself, or (for a small/fixed count)
  model it as named root fields (`upstream_primary_api_key`, `upstream_backup_api_key`).
- An UNMARKED field whose name matches
  `password|secret|token|credential|passphrase|private_key|apikey|api_key` (case-insensitive, at any
  depth) also needs a marker or a different name so the UI can avoid a plaintext-credential input.

### `x-busbar-ref`: referencing an engine object

`x-busbar-ref: "pool" | "group" | "model" | "provider"` on a field tells busbar-ui to render a
picker populated from the matching admin listing endpoint, instead of a free-text box, closing the
"typo'd reference only discovered at apply time" failure mode. This is a UI rendering hint ONLY:
there is deliberately no server-side (or pack-time) enforcement of the value, because
pool/group/model/provider names are runtime data scoped to a single busbar instance. No manifest
schema, and no single fleet member's `describe`, could ever enumerate the valid set for an entire
fleet at template-authoring time. A fleet template using `x-busbar-ref` is validated per-member, at
apply time, against that member's own admin API listing.

### Restart scoping

Whether a settings change needs a process restart to take effect is a property of the ENGINE's
binding lifecycle for that plugin `kind`, not something a plugin author has visibility into:
`store`/`secret` plugins bind once at process start (every field is restart-scoped by construction);
`hook`/`auth` plugin registries rebuild hot. The default is therefore DERIVED from `kind`, not
plugin-declared (every kind other than `hook`/`auth` falls through to the fail-safe `restart-required`
default; see `kind_restart_default` in `busbar-plugin-loader`):

| kind     | default            |
|----------|--------------------|
| `store`  | restart-required   |
| `secret` | restart-required   |
| `hook`   | hot-appliable      |
| `auth`   | hot-appliable      |
| `export` | restart-required   |
| `plane`  | restart-required   |
| `transport` | restart-required |

The export row is the setting-schema default. At runtime, settings of an existing instance of the
same module are offered through live refresh; a refused refresh retains its prior settings. Export
instance membership, module and streams/fields projections remain restart-to-apply for push delivery;
the named-map admin response reports pending changes through `reload_to_apply` and `note`.

## Signing and packaging

Generate a keypair once (the private half is your signing secret; the public half is what
operators allowlist):

```sh
busbar-plugin-pack keygen
# private (BUSBAR_SIGN_KEY, keep secret): 9f2c...
# public  (publishers allowlist / BUSBAR_RELEASE_PUBKEY): 4ab1...
```

Then sign and package in one step:

```sh
BUSBAR_SIGN_KEY=9f2c... busbar-plugin-pack pack \
    --lib target/release/libmy_store_plugin.so \
    --name acme-store-dynamo --alias dynamo --kind store \
    --version 1.0.0 --publisher acme \
    --license Apache-2.0 \
    --out acme-store-dynamo-1.0.0-x86_64-linux.tar.gz
```

The tool computes the `sha256` binding, signs the canonical manifest, self-checks the result
against the same structural validation Busbar runs at load, and writes the tarball. For local
development, `--allow-unsigned` (with no `BUSBAR_SIGN_KEY`) packages an unsigned tarball that
Busbar loads only under `plugins.trust.allow_untrusted: true`, with an unknown publisher name.
An unsigned artifact claiming a configured publisher or Busbar is a hard refusal.

`--kind` selects the plugin kind (`store` / `secret` / `auth` / `hook` / `export` / `plane` / `transport`). A `kind: hook` pack adds
the grant-declaration flags `--needs-prompt <no|ro|rw>` and `--needs-user <no|ro>`, which stamp the
signed manifest `needs` field. The core enforces the actual projection, so a plugin can never
receive more than it declared.

Every first-party plugin is published as `busbar` and SEALED: one release manifest lists every
plugin artefact of the release (name, version, target, SHA-256 of its canonical manifest), the
release signer signs it once, and each tarball carries it with the keys document that names that
signer. The [verification guide](verify.md) identifies the embedded public roots used to verify
that document. A release packs every plugin unsigned;
`busbar-plugin-pack release-manifest`, `envelope` and `seal` build the seal, and `seal` refuses any
tarball that does not verify through the chain against the compiled-in roots. The design, formats
and refusals are in [design/release-trust.md](design/release-trust.md).

Every plugin lives in its own repository with its own CI and release workflow. Busbar's own
release does not build or re-publish plugin tarballs: download the tarball for the plugin you
need from *that plugin's own* release, not from busbar's.

Regardless of which repo's Release page a tarball comes from, release binaries embed the matching
public key, so every first-party plugin verifies with zero configuration. The signature is what
establishes first-party trust, not the hosting repo.

## Fail-closed loading

The guarantee is uniform across every plugin kind: a configured plugin that cannot load (a
missing or untrusted tarball, the wrong `kind`, a `dlopen`/ABI failure, or a reference to a plugin
while `plugins.enabled: false`) is a **hard boot / config-apply error**, named at the flag or file.
A dropped store, secret backend, identity provider, or security gate never silently disappears or
degrades to open. `busbar --validate` catches offline configuration, artifact and trust failures
before boot. It cannot prove a successful native opening, Store recovery or backend readiness.

## How plugins are secured

Running third-party native code inside a gateway is the sharpest tool in this codebase, so the
design is fail-closed at every layer. The threat model, plainly: an attacker who can write to the
plugins directory, tamper with a tarball in transit, or push an artifact at the admin API must not
get code executed, and a compromised or replayed plugin must not load.

1. **Off by default.** `plugins.enabled` defaults to `false`. Nothing in the directory is read,
   let alone executed. Dropping a file somewhere is never enough.
2. **Signature trust, not location trust.** A plugin loads because its manifest signature verifies,
   not because of where the file sits. Busbar's release public key is embedded in the binary, so
   busbar-signed plugins are trusted with zero configuration. Third-party publishers must be
   explicitly allowlisted by key and exact plugin names. Unsigned or unknown-publisher plugins are logged and skipped
   unless the operator sets `allow_untrusted`,
   and a skipped plugin is never `dlopen`ed: its initialization code never runs, not at boot, not
   from the admin catalog, not from `--list-plugins`. A FIPS build (`EXTERNAL_PLUGINS = false`)
   supports the same dropped-in and compiled-in plugins as the standard edition and classifies every
   plugin into three compliance tiers: `fips_verified` (first-party busbar plugin whose release seal
   attests the `crypto-graph` and `fips-verify` gates for the active backend and uses host
   cryptography), `known_non_fips` (for example Oracle or MySQL store plugins that rely on
   non-FIPS authentication or native client cryptography), or `unverified` (third-party plugins,
   unsigned plugins permitted by `allow_untrusted`, or unattested releases). By default
   (`plugins.trust.fips_strict: false`), `known_non_fips` and `unverified` plugins are admitted
   under normal signature trust rules with explicit compliance callouts: `BUSBAR-6022` warnings in
   boot logs and `--validate`, `non_fips_plugin_loaded` entries in `/api/v1/admin/info` warnings,
   the structured `fips` object (`status`, `compliant`, `notice`) in `/api/v1/admin/plugins`, and a
   degraded `plugin.fips.non_compliant` audit record. Operators who require strict fail-closed
   enforcement can set `plugins.trust.fips_strict: true` to refuse `known_non_fips` and
   `unverified` plugins (`external_crypto` or `crypto_unattested`, BUSBAR-6002, and a rejected
   `plugin.trust` audit record).
   Compiled-in plugins are built in the same build and are classified under the same policy.
3. **Anti-downgrade.** A validly-signed but OLD release is still a signed artifact an attacker can
   replay. Every trusted plugin, Busbar's own and those signed by a publisher configured in
   `plugins.trust.publishers`, is automatically floored at the **highest version of that plugin
   this deployment has already seen and loaded** — a per-plugin-name high-water mark, raised only by
   a load busbar itself performed. It needs no configuration. A name busbar has never loaded carries
   no floor (a first install is not a downgrade), and the floor is per name, so it tracks each
   plugin's own version line rather than the engine's. `plugins.min_versions` pins additional floors
   by manifest name and applies to first- and third-party alike. A floored plugin must prove, with a
   trusted signature over a version at or above the floor, that it meets it. No opt-in flag relaxes
   a floor.

   An `allow_untrusted` load proves no version, so it neither carries nor raises an automatic floor.

   To install an older trusted version **deliberately**, roll the plugin back explicitly (the
   audited `plugins.rollback` admin action). The pin it persists replaces the automatic floor for
   that plugin name and no other, so rolling one plugin back never admits a stale copy of another.

   The marks belong to the configured Store, keyed by host and canonical plugin name. Ordinary
   registry validation checks them without changing them; real boot and rebuild admission raises
   them atomically before later native plugin loading. Busbar does not read or write
   `plugin-highwater.json`, including when `BUSBAR_DATA_DIR` is set. A durable Store preserves
   the floor across restarts; an ephemeral memory Store loses its contents on restart.

   **Bootstrap artifacts need an operator archive pin.** The Store cannot authorize its own native
   code using a floor that cannot be read until that code opens it. Before Store recovery, every
   selected dropped-in Store, required secret plugin, transport, and early plane grammar probe
   therefore needs an exact
   `plugins.fetch[].sha256` in the operator's base `config.yaml`, matching its archive filename.
   This is the SHA-256 of the complete signed `.tar.gz` archive, rather than the library digest
   inside its manifest. The pin is checked against the exact archive bytes retained by discovery;
   replacing the file after the scan cannot substitute another image. The existing signature,
   publisher, and `min_versions` checks still apply. Linked bootstrap plugins are bound to the
   binary and need no archive pin. Unused dropped plugins need no bootstrap pin unless the host
   must probe their native grammar before parsing the configuration; such dropped planes also
   require a base archive pin before that probe.

   This is an explicit operator authorization for bootstrap code before the Store is readable;
   the Store floor is then checked before subsequent native loads. A Store-owned rollback pin
   cannot authorize execution needed to read that same Store. To upgrade or roll back a bootstrap
   dependency, install the intended signed archive and update its base fetch hash together before
   restarting; an admin install or rollback that disagrees with the base archive pin is refused
   before publication. Previously unpinned dropped bootstrap configurations must add these hashes
   when upgrading to 1.6.0. No new configuration key is required.

   The same pre-staging gate covers all seven kinds, including cold plugin checks invoked by
   `--validate` and native migrations invoked by standalone `busbar-migrate`. These commands open no
   application Store; any dropped native checker or migrator they execute must therefore carry
   the immutable fetch pin from their operator input. A valid publisher signature does not replace
   the matching operator archive hash. A missing pin is an actionable refusal,
   rather than permission to execute an unbounded older artifact. Once the Store is bound, each
   actual native opening rechecks its exact candidate against the Store floor, even if its
   registry was captured earlier. Standalone loader-library tools retain their own explicit
   policy; this gate is installed by the shipping Busbar composition root before discovery.

4. **Structural fail-closed.** Before trust is even consulted, every tarball must unpack cleanly
   (bounded sizes, exactly two members, no path tricks), the manifest must be complete and
   well-formed, `sha256(lib)` must match, and the `abi_version` must be one this binary speaks.
   With plugins enabled, ANY invalid artifact in the directory aborts boot with the file and the
   exact reason named. There is no partial or degraded boot.
5. **Conflicts are hard errors.** No two loadable plugins may share a name or alias, and no alias
   may collide with another plugin's name. You cannot run a first-party plugin and a
   third-party plugin that claim the same alias; boot stops and names both.
6. **Verified bytes are the loaded bytes.** The tarball is unpacked and verified fully in memory;
   the manifest never touches disk. On Linux the verified library bytes go into a sealed `memfd` and are
   loaded from `/proc/self/fd/N`: no disk file, no path for anyone to race or swap. If the memfd
   cannot be created or loaded, busbar logs a warning and falls back to the private staging
   directory described next. On macOS
   and Windows the verified bytes are written to a fresh file inside a per-process private
   staging directory and loaded from there, and the file is checked against the verified bytes at its
   name immediately before the load and again after it (a change unloads the image and refuses it). On
   macOS that directory is created `0700`, the file is created new without following a symlink and
   made `0400` before the load, and the check also requires this process's uid, mode `0400`, a single
   link and the same inode at the name. On Windows the file is created new and exclusively, then held
   open read-only with read sharing only while it is loaded and for the life of the process, so nothing
   can open it to write, rename or delete it. Mode bits do not exist there, so the staging directory and
   file are created with whatever the inherited ACL grants — in practice the per-user ACL on
   `%TEMP%`, which is narrower than a world-writable `/tmp` but is NOT the `0700` guarantee, and an
   operator running busbar as a user whose `%TEMP%` is shared does not get one. The properties that
   do NOT depend on mode bits hold on every platform: the file is regenerated from the verified
   bytes on every load and a pre-existing on-disk library is never loaded. Admitted libraries remain mapped for the process lifetime, including after instance shutdown; releasing an instance is not a library unload. The operating system releases the mapping when the process exits. There is no time-of-check/time-of-use window between
   verification and load. The boot-time sweep of staging left by a **crashed** prior process is
   **unix-only**: it decides a prior pid is dead with `kill(pid, 0)`, and on Windows that liveness
   test is not implemented and reports every pid as alive, so the sweep removes nothing. A Windows
   deployment that crashes therefore accumulates one abandoned staging directory per crash under
   `%TEMP%`, to be cleared by the OS temp cleaner or by hand. This costs disk, not integrity —
   nothing on disk is ever trusted input, so an abandoned directory cannot be loaded from.
   Location: every per-process staging directory (`busbar-plugins-<pid>-<random>`) lives under
   ONE dedicated parent, `$TMPDIR/busbar-plugin-staging-<uid>` on unix
   (`%TEMP%\busbar-plugin-staging` on Windows), created owner-only; busbar refuses to stage under
   a parent that is a symlink or owned by another user. The boot sweep lists that parent only,
   never the whole temp directory, so boot time does not grow with the size of `$TMPDIR`.
   Staging directories left at the top of the temp directory by a pre-1.6.0 busbar are not swept;
   the OS temp cleaner reaps them, or remove `$TMPDIR/busbar-plugins-*` by hand.
7. **The plugin boundary is confined.** The FFI for plugins is confined to `busbar-ffi`, and every
   `unsafe` site in the tree is registered with its count in `unsafe.yaml`. The loader also bounds every plugin response (a buggy or
   hostile plugin cannot force an unbounded allocation).
   **Plane isolation is enforced, not a convention.** A plane's unit may nest only into routes its
   own plane instance claims. A nest that selects a route another plane instance claims is refused
   before that plane runs or any money opens, whatever the route's auth class, with
   [BUSBAR-7113](diagnostics.md) and one `nest_refused` audit record. The one way across is the
   operator's explicit grant: a hook's `child_dispatch` grant names the plane, operation and target,
   and its child is confined to exactly that route (see [hooks.md](hooks.md)).
8. **Pre-flight checks are shared; boot checks the effective runtime configuration.**
   `busbar --validate` reads the selected config and provider catalog, checks consistency and
   trust policy, scans locally available plugin artifacts, plans their selection, resolves the
   secret references whose secret plugin is linked into the build, and checks the others against
   the admitted secret plugins. Authorized native grammar/check callbacks may run;
   dropped callbacks require the exact operator archive pin described above. It does not download plugins, open a Store,
   recover its admin config overlay, or prove plugin `open`/readiness or backend reachability.
   Boot recovers the overlay from the base Store (unless config is locked or `--config-only` skips
   recovery), validates the resulting effective configuration, and opens its dependencies. A
   successful offline validation therefore does not guarantee that the plugin half of boot succeeds.

What signing does NOT do: a trusted plugin still runs with Busbar's privileges, exactly like a
compiled-in backend would. Signing answers "is this the artifact its publisher shipped, unmodified,
and current"; it does not sandbox the publisher. Allowlist publishers you would be willing to link
into the binary.

## Cryptography in plugins

Owner rule (5 Dec 2026), binding on every first-party plugin:

- **All cryptography goes through the Engine's host crypto**: `busbar_plugin_sdk::host::HostExt` and the
  `host::alg` numbers. In a FIPS build that is the validated AWS-LC module; in every build it is the one
  backend the Engine was built with.
- **No direct crypto crate in a plugin's shipped graph**: no RustCrypto crate (`aes`, `cbc`, `des`, `md-5`,
  `sha1`, `sha2`, `hmac`, `pbkdf2`, ...), no `ring`, `openssl`, `rustls` or `aws-lc-*`. A crypto crate may
  appear only under `[dev-dependencies]`, for a host test double.
- **A missing algorithm is an additive host extension, never a crate.** The first such extension is core 2.2
  (below).
- **FIPS hosts refuse non-approved algorithms** (MD5, DES, MD4). The host answers `UNAVAILABLE`
  (`CryptoErr::Unavailable`; `?` turns it into REFUSED `R_UNSUPPORTED`), and DES and MD4 have no host
  algorithm number at all (`INVALID` on every host). The plugin must refuse that protocol mode with a clear
  error of its own (for example, "md5 password authentication is unavailable on a FIPS Engine; use SCRAM"),
  never fall back to its own code.
- Enforced automatically in CI by the plugin dependency-graph check.

### Core 2.2 host algorithms (stamping follows use)

Core 2.2 adds three host algorithms, additive over core 2.1 (no struct, entry or kind layout changes):

| `host::alg` | Number | Request | Answer |
|---|---|---|---|
| `PBKDF2_HMAC_SHA512` | 33 | key = password (RAW), data = salt, param = iterations 1..=10,000,000 | 64 bytes |
| `AES_CBC_ENCRYPT` | 100 | key = RAW 32 bytes, aux = 16-byte IV, data = whole 16-byte blocks | same length |
| `AES_CBC_DECRYPT` | 101 | as `AES_CBC_ENCRYPT` | same length (plaintext, wiped like `aead_open_into`) |

CBC is raw: no padding is added or removed, so the plugin pads. The SDK methods sit behind the SDK feature
`core-2-2`:

```rust
fn pbkdf2_sha512_into(&self, password: &[u8], salt: &[u8], iterations: u32, out: &mut Digest) -> Result<(), CryptoErr>;
fn aes_cbc_encrypt_into(&self, key: &[u8; 32], iv: &[u8; 16], data: &[u8], out: &mut Vec<u8>) -> Result<(), CryptoErr>;
fn aes_cbc_decrypt_into(&self, key: &[u8; 32], iv: &[u8; 16], data: &[u8], out: &mut Vec<u8>) -> Result<(), CryptoErr>;
```

Enabling `core-2-2` is also what makes `plugin!` stamp core 2.2. A plugin built without it stamps core 2.1,
exactly as before, and keeps loading on a 2.1 Engine; a plugin built with it needs an Engine that speaks
core 2.2 (a 2.1 Engine refuses it at load, naming both versions). A C plugin stamps `BB_CORE_MINOR` /
`BB_GENERIC_FP` (2.1), or `BB_CORE_MINOR_2_2` / `BB_GENERIC_FP_2_2` when it calls a core 2.2 algorithm. A
FIPS backend applies SP 800-132 to PBKDF2-HMAC-SHA512 as it does to SHA-256 (a password of at least 14 bytes,
a salt of at least 16 bytes, 1,000 to 10,000 iterations) and answers anything outside it `UNAVAILABLE`.

### Core 2.3 AnswerSlab (stamping follows use)

Core 2.3 adds the additive single-record `ANSWER_SLAB` (`0x0063`) answer container (`OWNER-ANSWERSLAB-ABI-2026-12-22`),
keeping `Entry`, the 72-byte `Call`, `RawOut`, and every BASE kind fingerprint byte-identical:

- **Opt-in by capability:** Plane plugins declare `D_ANSWER_SLAB` (`0x01D1`, plane revision 5) and transport
  plugins declare `D_ANSWER_SLAB` (`0x018A`, transport revision 2). The host refuses `ANSWER_SLAB` from any
  plugin that did not declare it.
- **Feature-gated SDK API:** `SlabBuilder`, `plane::answer_slab`, `Items::answer_slab`, `Out::write_slab`,
  `Declare::answer_slab`, and `Sink::write_slab` sit behind the SDK feature `answer-slab`.
- **Stamping follows use:** A plugin built without `answer-slab` keeps stamping core 2.1 (or 2.2 with `core-2-2`)
  and loads on older Engines unchanged. Enabling `answer-slab` makes `plugin!` stamp core 2.3
  (`BB_CORE_MINOR_2_3` / `BB_GENERIC_FP_2_3` for C plugins), requiring a core 2.3 Engine.

## Plugin secrets

A plugin declares the opaque credential fields it needs in its settings schema. Core resolves
declared secret references before settings cross the ABI. Only references are persisted in the
overlay, and an unresolved reference refuses the load. Use the host credential contract for
secret custody; resolving a setting does not grant access to another plugin or core persistence.

## Inspecting and validating

```sh
$ busbar --list-plugins
plugins dir: plugins (plugins.enabled: true)
FILE                               NAME                     ALIAS        KIND   VERSION   SIGNATURE                STATUS
busbar-store-example-1.6.0.tar.gz  busbar-store-example     example      store  1.6.0     first-party              LOADS (store.module: example)
busbar-store-other-1.6.0.tar.gz    busbar-store-other       other        store  1.6.0     first-party              ready
acme-store-dynamo-1.0.0.tar.gz     acme-store-dynamo        dynamo       store  1.0.0     unknown-publisher        SKIPPED: publisher 'acme' is not in the allowlist; ...
old-example.tar.gz                 busbar-store-example     example      store  1.2.0     trusted (below floor)    REJECTED: ... (anti-downgrade)
broken.tar.gz                      -                        -            -      -         INVALID                  INVALID: manifest.json does not parse: ...
```

`--list-plugins` is manifest-only: it never loads plugin code, so it is safe to run against a
directory full of untrusted artifacts. `busbar --validate` validates
`config.yaml`, `providers.yaml`, and every plugin manifest (structure, signature and trust,
conflicts, ABI, version floors). It can execute authorized native grammar/check callbacks, but
does not open the application Store or recover its overlay. Exit 0 means these offline checks
passed; opening, readiness and backend failures can still prevent boot.

The admin API exposes the same manifest-only catalog (`GET /api/v1/admin/plugins?type=store`) and
can install or remove tarballs remotely through the identical trust gate; see
[admin-api.md](admin-api.md).

## Versioning a plugin's settings and data

Core converts the keys it owns. Everything inside your plugin's settings block, and everything your
plugin stores for itself, is yours to convert. Core keeps no version of a plugin's settings and
never reads a block's format: it hands the bag to `open` and writes back whatever `open` says is the
canonical bag. See [Upgrading Busbar](migration-1.6.md#how-every-upgrade-works) for what the operator sees.

- **The format marker.** Put a whole-number `format` key in your settings bag. A bag with no marker
  is the shape your first release read (format 0). Each time a release changes what an old bag
  means, raise the number and add one conversion step from the previous number.
- **`open` is the migration.** Convert an older bag in `open`, on every load path (boot, reload,
  admin install), then serve. A current bag is one marker read and no write. A bag newer than your
  plugin knows is refused `R_VERSION` with text starting `NEWER`, and nothing is written. Hand the
  converted bag back through `settled` (`abi::settled::config`, `abi::settled::core_cfg`).
- **One golden per rung.** For each format your plugin still reads, keep one old bag in your tests
  and the exact bag it must convert to. A conversion is never edited after it ships; a later change
  is a new rung with its own golden.
- **The adopted-root landing is frozen.** If your plugin adopts a root core used to own, the
  `D_ADOPTS_ROOT` target and the `D_LEGACY_CLASS` map describe the shape core's step lands the old
  section in. That landing is your first rung and may never be edited. A later restructure is a
  new rung in your own conversion, never a change to those declarations.

This binary does not yet have `D_FORMATS`, the SDK `ladder` helper or `FMT_CHECK_SETTLES`; the
ladder is written by hand in `open` until they land.
