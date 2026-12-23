# Configuration reference

Busbar reads **two YAML files** at startup:

| File | Default path | Override | Purpose |
|---|---|---|---|
| Provider catalog | `providers.yaml` next to config.yaml | `--providers <path>` flag, a nonempty `BUSBAR_PROVIDERS` launcher variable (1.5.5 form), or `providers_file:` in config.yaml | Shipped map of provider names → protocol, base URL, error map. Operators rarely edit this. |
| Deployment config | `/etc/busbar/config.yaml` | `-c`/`--config <path>` flag, or `BUSBAR_CONFIG` env | Your site's providers (with secret references for credentials), models, pools, auth, groups, pricing, store, and telemetry export. |

**Flag-first (1.6.0).** The config path resolves **`-c`/`--config` flag > `BUSBAR_CONFIG` env >
`/etc/busbar/config.yaml`**; the provider-catalog path resolves **`--providers` flag > nonempty `BUSBAR_PROVIDERS` > `providers_file:`
in config.yaml > `providers.yaml` next to the resolved config.yaml**.

Both files support `${VAR}` environment interpolation before YAML is parsed. A missing or malformed env var reference is a fatal startup error, Busbar refuses to boot rather than run with an incomplete config.

> Looking for a one-page map of every key? See [Config at a glance](https://getbusbar.com/docs/config-at-a-glance/).
>
> All defaults below are sourced from the config parsers and validation rules in `crates/busbar-config/src/` and the runtime constants they feed. Where a config field default differs from a runtime constant, both are noted.

---

## Table of contents

- [Environment variables](#environment-variables)
- [Environment interpolation](#environment-interpolation)
- [`config`, `config_version`, `telemetry`](#config)
- [The connection library (`providers:`)](#the-connection-library-providers)
  - [Catalog fields](#catalog-fields)
  - [Health probing](#health-probing)
- [`config.yaml`](#configyaml)
  - [`listen`](#listen)
  - [`tls`](#tls)
  - [Listeners without TLS](#listeners-without-tls)
  - [`auth`](#auth)
  - [`groups`](#groups)
  - [`pricing`](#pricing)
  - [`rate_card` and `per_request_fee`](#rate_card-and-per_request_fee)
  - [`store`](#store)
  - [`providers`](#providers)
  - [`models`](#models)
  - [`pools`](#pools)
    - [Members and weights](#members-and-weights)
    - [Pool `hooks`: ordering and gates](#pool-hooks-ordering-and-gates)
    - [`breaker`](#breaker)
    - [`failover`](#failover)
    - [`on_exhausted`](#on_exhausted)
    - [`affinity`](#affinity)
    - [Context-length failover](#context-length-failover)
  - [`limits`](#limits)
  - [`export`](#export)
  - [Virtual keys and enforcement](#virtual-keys-and-enforcement)
  - [`plugins`](#plugins)
  - [`secrets`](#secrets)
  - [`trust`](#trust)
  - [`security`](#security)
  - [`advanced`](#advanced)
  - [`client_address`](#client_address)
  - [`shutdown`](#shutdown)
  - [`node`](#node)
  - [`telemetry.response_headers`](#telemetryresponse_headers)
  - [`outbound`](#outbound)
  - [Advanced settings reference](#advanced-settings-reference)
  - [Login attempt limits](#login-attempt-limits)
  - [`outbound.tls`](#advancedtls)
  - [`providers_file`](#providers_file)
  - [`log`](#log)
- [Reserved names](#reserved-names)
- [Minimal working example](#minimal-working-example)
- [Full annotated example](#full-annotated-example)
- [Startup validation summary](#startup-validation-summary)

---

## Environment variables

The environment variables Busbar reads by design (excluding test-only `BUSBAR_T_*` / `BUSBAR_SENTINEL_*` names):

| Variable | Where read | Purpose / default |
|---|---|---|
| `BUSBAR_CONFIG` | boot (config path) | Path to `config.yaml`. Default: `/etc/busbar/config.yaml`. **The one bootstrap env var**: it locates config.yaml itself. Overridden by the `-c`/`--config` flag. |
| *(each provider's `api_key: { env: VAR }` reference)* | secret resolution at boot | The env var **named by** the secret reference holds that provider's upstream credential. Resolved once at boot per provider; unset is a fatal boot error (use `api_key: none` for a keyless upstream). |
| *(any `${VAR}` in `config.yaml`)* | config load | Expanded before YAML is parsed. Unset → fatal boot error. |

`ADMIN_TOKEN_SHA256` is not special-cased in the code. The examples on this page use it only as the `${...}` interpolation that fills the operator credential's digest (`identity-providers.admin-tokens.settings.sha256`). Any variable name works.

**CLI flags for the input files (1.6.0).** `-c`/`--config <path>` (also `--config=<path>`) points
Busbar at config.yaml, taking precedence over `BUSBAR_CONFIG`; `--providers <path>` (also
`--providers=<path>`) points it at the provider catalog, taking precedence over `providers_file:`.
See [Operations → Process configuration](operations.md#process-configuration).

**Operational environment overrides are retired in 1.6.0, and an old launcher still starts.**
Boot and `--validate` say one `BUSBAR-3029` line for each retired launch variable that is set,
never echoing its value, and go on: `BUSBAR_PROVIDERS` is read as the catalog path, as 1.5.5 read
it, unless `--providers` names one; `BUSBAR_UPSTREAM_HTTP1_ONLY` and
`BUSBAR_UPSTREAM_H2_PRIOR_KNOWLEDGE` are applied over their configuration keys, as 1.5.5 applied
them (`0` or empty is off, anything else on); `BUSBAR_WORKER_THREADS` and `TOKIO_WORKER_THREADS`
choose the data-plane worker count around `advanced.worker_threads`, as 1.5.5 ordered them (see
[`advanced.worker_threads`](#advancedworker_threads)). Move the values into configuration using
[the environment-input mappings](migration-1.6.md#environment-inputs) and remove the variables
from the launcher when convenient. An empty `BUSBAR_PROVIDERS` selects nothing and counts as unset.

`BUSBAR_CONFIG_OVERLAY` is a separate one-time selector for the old overlay, whose contents are
folded into `config.yaml` on upgrade; runtime configuration is persisted through the Store.
`BUSBAR_CONFIG` (bootstrap) and explicit secret `{ env: NAME }` references remain supported.

**`RUST_LOG` is not read (1.6.0).** The console log filter is [`log:`](#log) in config.yaml, or
`--log <filter>` for one run. When `RUST_LOG` is set, the start says once that it is ignored and
names `log:` and `--log`; its value is never read or printed.

### `config`

The top-level `config:` block is config-**management** policy: whether the admin API may mutate config at runtime. Runtime mutations persist exclusively through the operator's base `store:`, which anchors overlay recovery. A durable Store preserves them across restart; the memory Store is ephemeral. There is no independent overlay file.

```yaml
config:
  locked: false                 # false = mutable (admin API may change config); true = immutable/GitOps
```

- **`locked: true`**: admin-API config mutations are refused at runtime; change config by editing `config.yaml` + `POST /config/reload`. The overlay is ignored.
- Mutable management requires the Store's atomic conditional-record capability. Persistence must succeed before a new config generation is published; failure refuses the mutation.
- A read-only config directory has no effect on Store persistence. `config.overlay` (including file and boolean selectors) is not part of the current grammar and is refused. One-time migration removes that selector while preserving `config.locked` and imports old file state separately. Serving does not read `BUSBAR_CONFIG_OVERLAY`.
- Boot recovers the complete overlay from the base Store before opening effective application plugins. An unavailable, incomplete, corrupt or newer overlay refuses recovery. `--config-only` explicitly ignores it (left untouched) without deleting its Store records. `--validate` does not open a Store or recover its overlay. See [Operations](operations.md#config-mutability-locked--overlay) for recovery and anchor changes.

### `config_version`

`config_version: 1` is the config stamp, `config.yaml`'s first key. An unstamped 1.5.5 config
must be migrated once with the standalone `busbar-migrate <config.yaml>` binary, which writes the
stamp and keeps the sealed original beside it as `config.yaml.1.5.5` (see
[the 1.6 upgrade instructions](migration-1.6.md)); booting `busbar` directly on an unstamped
config refuses with `BUSBAR-9007`. A config that already carries the stamp is read as written; a
value other than the current one is refused at boot. A new 1.6.0 config starts with
`config_version: 1`; never edit the stamp of an upgraded file.

### `telemetry`

The in-process metric registry. On by default, whatever the `export:` instances are; an export recorder
only raises the retention.

```yaml
telemetry:
  enabled: true            # default true. `false` is the one way to turn it off; /metrics then answers 503 telemetry_disabled
  retention_seconds: 300   # default 300
  max_lane_series: 1024    # default 1024: lanes that get their own request-duration series before the rest fold into target="other"
```

### Plane sections and `issuer`

A plane owns its own top-level section (`pools:`, `tools:`, `agents:`, `streams:`, `decisions:`, and
any other registered plane), parsed by that plane and documented in that plane's own documentation:
[MCP](https://github.com/GetBusbar/busbar-plane-mcp/blob/main/docs/mcp.md), [A2A](https://github.com/GetBusbar/busbar-plane-a2a/blob/main/docs/a2a.md) and
[voice.md](https://github.com/GetBusbar/busbar-plane-streaming/blob/main/docs/voice.md). Core reserves only the words listed under [Reserved names](#reserved-names) inside
a plane section. `issuer:` is likewise an opaque section owned by the OAuth authorization-server
plane (the MCP protected-resource metadata and its authorization servers); see that plane's
documentation. Both are judged by their owners, not by this reference.
When the issuer fetches a client ID metadata document (a `client_id` that is an `https://` URL), it
reads at most 5 KiB (5,120 bytes) of the document: a document of exactly 5,120 bytes is read, a
longer one is refused and that `client_id` is an unknown client; a refused document is not cached, and the next request fetches it again.
A client named this way is held in memory for five minutes and never written to the store. Requests
for the same document share one fetch, and the first fetch of a document counts against its source's
registration limit. When that limit, or the number of fetches allowed at once, is reached, the
answer is `503 temporarily_unavailable` with `Retry-After`, never `invalid_client`. The issuer's
metadata states `client_id_metadata_document_supported: true` while it can fetch one.

The issuer serves the audiences its routes are bound to: a route's own `audience`, else its plane's
`canonical_uri`, else the plane's mount below `public_url`. It is built once, at boot. An apply or
reload that changes `public_url` or that set of audiences while the issuer serves, or that would
start an issuer that is dormant, is refused with `409 restart_required`. A bare `issuer:` key is the
same as no `issuer:` block.

#### Binding a route to its auth instances (`<plane>.routes.<id>.auth_instances`)

Planes know nothing of auth, and auth plugins know nothing of planes: core authenticates a request,
then calls the plane. A plane only states the class of caller a route admits (a key holder, anyone,
or a **signed sender**). Which configured auth instances judge a route is core configuration, keyed
by the plane instance's section and the route's id:

```yaml
identity-providers:
  openai-webhooks:
    module: webhook-signature
    settings:
      variant: standard-webhooks
      signing_secret: { env: OPENAI_WEBHOOK_SECRET }   # whsec_...

pools:
  routes:
    "11": { auth_instances: [openai-webhooks] }        # POST /v1/llm/webhooks/openai
```

- **Signed-ingress routes are not served until bound.** A route whose caller is a signed sender
  (a webhook such as `POST /v1/llm/webhooks/openai`, route `11` of the plane rooted at `pools:`) has no verifier
  until an entry here names one. Unbound, it is not mounted: a request to it is answered exactly as a
  request to no route, and the boot log says `route '<plane>/<id>' ... is not served`.
- **Bound, core verifies before the plane sees a byte.** The named instances verify the signature
  over the exact body received. A missing or wrong signature, a body changed after signing, or a
  message delivered a second time (each message id is admitted once) gets the one `401`, and the
  plane is not called. Whether a signed route opens a unit is the route's own stated admission; a delivery route that states none is never billed.
- **A route that states its caller's credential header and has no entry here** (plane-llm's Bedrock
  routes state `authorization`, where SigV4 arrives) is judged by every configured auth instance that
  reads that header (never one opened only for `auth.admin_auth`), and by the built-in `keys` where
  `auth.chain` names it: `keys` reads a Busbar key from `authorization` as a Bearer (or from the
  carriers its chain entry names). So `auth.chain: [keys, aws]` admits a SigV4-signed request and a
  Bearer key alike on the Bedrock routes; a credential no member accepts is refused. With no member
  reading the header the route is not mounted. A signed-ingress route never takes `keys` this way.
- Each name must be an instance defined under `identity-providers:`; an empty list, an unknown name
  or a route id the plane instance does not serve refuses the configuration, naming the route.

#### A route's media listener (`<plane>.routes.<id>.media.listen`)

A plane route that declares media sessions (a caller's session description answered with a datagram
session) is served only when core has a datagram listener for it. The listener is core configuration,
keyed like `auth_instances` by the plane instance's section and the route's id:

```yaml
streams:
  routes:
    "2": { media: { listen: "203.0.113.5" } }
```

- `listen` is an **IP address with no port**. Each media session binds its own UDP port (port 0) on that
  address, so a written port, a host name or an empty value refuses the configuration, naming the path.
- Media sessions also need the build's datagram transport and a crypto provider with datagram TLS. When
  any of these is missing, or the route declares no media sessions, the route still serves its requests
  but every session description it would accept is refused as unavailable.
- Every far address a media session names is judged by the destination policy (`advanced`) before a byte
  is sent to it. Each refusal is an audit row: `datagram_target_denied`, `dtls_fingerprint_mismatch`
  (the far certificate did not match the digest its session stated) and `datagram_session_ended` (core
  ended the session, with its reason).
- DTLS peer certificates are limited to 2,048 bytes of DER; a larger one ends the handshake with the reason `peer_cert_too_large` (a session failure, not an audit row).

---

## Environment interpolation

### Syntax

Only the **brace form** `${NAME}` is expanded. Bare `$NAME` is passed through unchanged.

```yaml
providers:
  internal:
    base_url: "https://${LLM_GATEWAY_HOST}/v1"   # expanded: the env var's value is substituted
    api_key: { env: INTERNAL_KEY }               # NOT interpolation: a secret REFERENCE, resolved at boot
```

Most secrets never need `${VAR}` interpolation at all: credential fields are secret references
(`{ env: VAR }` / `{ file: /path }` / `{ module: <secret-plugin> }`) resolved by the secret
subsystem at boot. Interpolation remains for non-secret values (hosts, paths, names).

While busbar runs, every secret a plugin reads through its secret handle is re-read every 30
seconds (a leased value renews at its lease end instead): a rotated `{ file: }` secret reaches the
plugin's next read with no reload, and the value it replaced stays masked in the plugin's logs. A
re-read that fails keeps the old value and reports
[BUSBAR-8028](diagnostics.md#plugin-credential-rotation-failed). A source that answers not found or
permission denied twice, a second apart (a deleted secret file), revokes the value: it is dropped, the
plugin's next read is refused, and an upstream credential built from it lapses (BUSBAR-8027).

### Error cases

| Situation | Behavior |
|---|---|
| `${NAME}` where `NAME` is unset | Fatal boot error: `unset environment variable: NAME` |
| `${NAME` with no closing `}` | Fatal boot error: `unclosed variable reference...` |
| `${}` (empty name) | Fatal boot error: `empty variable name in ${}` |
| Value contains a control character (`\n`, `\r`, `\t`, NUL, DEL, U+0085, U+2028, U+2029) | Fatal boot error, prevents newline-based YAML-structure injection via env vars |
| Value would change the config's YAML STRUCTURE when substituted (see below) | Fatal boot error, names the offending variable(s) where identifiable |

Ordinary punctuation (`: / @ . - # " , { } [ ] &` etc.) in env var values is allowed. There is no fixed forbidden-character list. Interpolation scans the entire raw file, including commented-out lines, so a `${VAR}` in a comment must still resolve.

### Structural-equivalence check

Beyond the control-character check above, every interpolated document is verified to keep the same
YAML *shape* the template declares. Concretely: the raw template is interpolated twice (once with
real values, once with an inert placeholder standing in for each `${VAR}`), both results are parsed,
and the two parse trees must have the same map keys, the same sequence lengths, and the same node
kind (map / sequence / scalar) at every position. A substituted value may change what a scalar leaf
*contains* (that's the entire point of interpolation), but it may never change how many keys a map
has, how long a sequence is, or what kind of node sits at a given position.

This closes a class of injection the control-character check alone cannot see: inside a YAML flow
collection (`{ }` / `[ ]`, used by this project's own examples, e.g. `client_tokens: [ "${VAR}" ]`),
a value containing a bare `,`, `"`, or `'` can splice in extra structure on a single line, with no
newline involved at all. Because the check is about *shape*, not content, it has no forbidden-character
list to maintain and no false positives on legitimate values that happen to contain YAML-"special"
characters but do not actually change the parsed shape. An LDAP DN with mandatory commas, a Windows
path with backslashes, a URL with a query string, or a value that changes a scalar's *inferred type*
(e.g. `port: ${PORT}`, where a real `8080` infers as a number, but the check does not compare scalar
values or types, only shape) all interpolate normally. Only a value that actually widens/narrows the parsed
structure is rejected.

A value containing an unescaped `"` still breaks a double-quoted scalar exactly as YAML's own grammar
says it does (that is not this check's job to prevent: it is the control-character check's cousin
concern, and an ordinary YAML parse error results either way, not a silent injection). A JSON blob
therefore does NOT interpolate cleanly if it is spliced into a double-quoted scalar: use a `{ file: ...
}` secret reference for that case instead of `${VAR}`.

---

## The connection library (`providers:`)

`providers:` is the one library of upstream connections for every plane. An **entry** is one connection to one
upstream surface: where it is, what it speaks, how Busbar authenticates to it, how the peer is trusted, and what the
operator consented to for it. A model API, an MCP server, an A2A agent and a decisions system are all entries of
the same map, read by the same resolver. An entry is written in two places that never overlap: the **catalog**
(`providers.yaml`) holds facts about endpoints, and `config.yaml` holds the credential and the consent.

An entry is one connection, one protocol, one plane and one credential binding. Every question about it has one
answer, read off the entry itself.

### The keys of an entry

One grammar serves a named entry and an inline one (a registration that writes the connection keys itself is an
unnamed entry with the same keys, judged by the same resolver).

| Key | Whose | Note |
|---|---|---|
| `protocol` | core reads, a plane defines | The word that names the owning plane. Core matches it against the dialect words the admitted planes declare and never reads its meaning. |
| `base_url` or `url`; `command` | core | One destination per entry. `base_url` is the 1.5.5 spelling and is kept; `url` is the same key. Write one, never both. |
| `api_key`; `auth`; the bound style's settings keys (`token_url`, `scope`, `subject`, ...) | core, then the auth image | Judged by that auth plugin's own schema, never by a plane. |
| `upstream_credentials`, `tls`, `allow_private`, `insecure_transport`, `health`, `resource` | core | `allow_private` and `insecure_transport` are consent keys: operator document only. |
| `error_map`, `path`, `path_base`, `model_capabilities`, and the dialect's options | the plane that declares `protocol` | Judged by that plane's provider schema. |
| `allow_metadata_hosts` | retired | Refused (BUSBAR-3136); `busbar-migrate` removes it. |

Any key that is none of these is refused at startup and in `--validate`, naming the entry and the key.

### Two reference forms

A registration either **names** an entry or **is** one.

```yaml
# named: the registration adds only its own plane's keys
pools:
  models:
    claude-sonnet:
      provider: anthropic
```

An inline registration writes the connection keys beside its own (an MCP server with `url`, `tls` and
`allow_private`, for instance), and is an unnamed entry. Trust keys (`pin`, the approval cadence, `tools_allow`)
stay on the registration in both forms: they are the record of a subject, not a property of the connection. An
entry's own pin is `tls.pin_spki`. A far end whose key is not the pinned one, whose certificate does not name
the host the entry is written at, or whose certificate chains to no root the entry trusts, is refused before any request byte as not trusted (`403`, recorded once as
`egress.tls_verification_failed`, logged `upstream_untrusted`, counted on `busbar_upstream_untrusted_total`) and is never counted as an outage: see
[Not trusted is not an outage](circuit-breaker.md#not-trusted-is-not-an-outage).

**`protocol` names the owning plane and is never restated on a reference.** The plane that declares an entry's
`protocol` word owns the entry: its provider schema judges the entry's plane-owned keys, and only its registrations
may reference it. A reference from another plane's block is refused, naming the entry, its protocol and both
blocks. A plane that declares exactly one word (`mcp`, `a2a`) takes an entry that states none. A plane that
declares several requires the entry to state one. One host that speaks two dialects is two entries, as the shipped
catalog already has `openai` and `responses`.

### Credentials

An entry states its credential exactly one way, and a reference cannot restate it. The plane sees a handle, never
the secret.

- **The short form** is 1.5.5's, unchanged: `api_key: { env: VAR }` (or `file`, or a secret plugin), plus an
  optional `auth` style word and that style's own settings keys. Core turns it into an implicit auth instance
  private to the entry.
- **A named instance:** `auth: <instance>` names an instance defined once under `identity-providers:`. That is how
  one credential serves two entries.
- **None:** `api_key: none` declares an upstream that takes no credential (a local Ollama or vLLM).

What the binary does today: the short form reaches a model or decisions provider only. A registration (an MCP
server under `tools.servers`, an A2A agent under `agents.agents`) does not present its entry's `api_key`. An entry
it references that states a credential reference is refused: `its providers: entry carries api_key, which a
registration's connection does not present; a static operator credential is bound by providers.<name>.auth:
<instance> naming an identity-providers: bearer instance that holds the secret, a per-caller credential by
upstream_credentials or token exchange (docs/token-exchange.md)`. Such an entry binds its credential with a named
instance on the `providers:` entry itself (the reference names the entry and restates nothing), or states
`api_key: none`:

```yaml
identity-providers:
  gh:
    module: auth-header
    settings:
      style: bearer
      credential: { env: GITHUB_TOKEN }
providers:
  github-mcp:
    auth: gh
```

### A registration's own `auth` form

A registration (an MCP server, an A2A agent) may state its binding inline, as `auth:` with exactly one form and
an optional `cache_max_s`. Core turns the form into an implicit auth instance private to the registration, owned by
the one admitted auth plugin that offers the form's style.

| Form | Style | Keys |
|---|---|---|
| `bearer: <secret ref>` | `bearer` | The secret reference only. |
| `api_key: { header, secret }` | `api-key` | `header` (where the key goes) and `secret` (a secret reference). |
| `token_exchange: { token_url, resource, subject_token, subject_token_type? }` | `token-exchange` | RFC 8693; `subject_token` is a secret reference. |
| `connection: { redirect_uri, credential?, ... }` | `caller-connection` | Each caller presents their own grant (`upstream_credentials: connection`). |

The `connection` form's keys split in two:

- **Core owns three things:**
  - `redirect_uri` (required). Its path is the connect callback core serves.
  - `credential` (optional), a secret reference. It reaches the plugin as its instance credential, through the
    same secret seam as the other forms. It is never a setting, and a pasted secret is refused.
  - The `resource` default. When the form states no `resource`, core passes the registration's own `url`.
- **Every other key belongs to the plugin.** Core forwards it to the plugin's settings verbatim and reads none of
  it: `issuer`, `issuers`, `client_id`, `authorization_endpoint`, `token_endpoint`, `client_metadata_url`,
  `client_name`, `scopes`, and any key a newer plugin adds. The plugin's own schema judges them when the instance
  opens. Which of them are required, and what discovered mode needs, is in the auth plugin's documentation.

A 1.6.0 form that states all seven keys (`issuer`, `resource`, `client_id`, `redirect_uri`,
`authorization_endpoint`, `token_endpoint`, `scopes`) means what it meant before.

```yaml
tools:
  format: 2
  servers:
    docs:
      url: https://docs.example/mcp
      upstream_credentials: connection
      auth:
        connection:
          redirect_uri: https://busbar.example/connect/docs/callback
          issuers: [https://login.example]
          client_metadata_url: https://busbar.example/oauth/client.json
          scopes: [docs:read]
          # resource: defaults to https://docs.example/mcp
```

### Consent: `allow_private` and `insecure_transport`

Consent is the operator's and is written under `providers.<name>` in `config.yaml` only. A catalog file that
states `api_key`, `allow_private` or `insecure_transport` is refused, naming the file, the entry and the key.

- `allow_private: true` lets the entry's own origin be a private or loopback address, which the destination guard
  refuses otherwise. It is required whoever wrote the `base_url`: writing it in `config.yaml` is not consent. Without
  it, a call to the provider fails and BUSBAR-5051 names the host and `allow_private`; boot is not refused. Cloud
  metadata, link-local and open-web addresses stay refused either way. A plugin instance's analogue is its own `private_reach`
  list of exact origins ([Instance private reach](#outbound)).
- An entry's `insecure_transport: { accept: plaintext, reason: "..." }` covers that provider's data dials.
  A provider without its own acceptance inherits its plane's (for example, `pools.insecure_transport`).
  The provider's outbound auth binding uses the provider's own acceptance only for a loopback `token_url`.
  When `auth` names an identity-provider instance, write the acceptance on that instance. A credential
  crosses in clear to loopback alone ([the plaintext rule](#advancedtls)).

A local server over plain HTTP, accepted:

```yaml
# providers.yaml (yours, not the shipped file)
ollama:
  protocol: openai
  base_url: http://127.0.0.1:11434
  error_map: {}
```

```yaml
# config.yaml
providers:
  ollama:
    api_key: none
pools:
  insecure_transport: { accept: plaintext, reason: "local Ollama on this host" }
  models:
    llama-local: { provider: ollama, upstream_model: "llama3.1:8b" }
```

### The catalog states facts, the config states consent

The shipped `providers.yaml` lists endpoints for every plane, in one file. A shipped entry does nothing until the
operator's `providers:` names it: the catalog never deploys, never holds a credential and never holds a consent
key. An entry whose `protocol` no admitted plane declares is inert, with one warning line, until a registration
references it (a reference then refuses boot, naming the plane to install). Your own catalog (`providers_file:` or
`--providers`) is read the same way and may state `http://` destinations.

### Naming

A name is a label in one flat namespace, unique across planes, so the `provider` field of a usage or audit
record identifies the surface and its credential. Use `<vendor>` for the vendor's model API or a vendor with one
surface (`anthropic`, `typesafe`), and `<vendor>-<surface>` for any other (`anthropic-mcp`, `openai-decisions`,
`openai-realtime`). Nothing parses the suffix: the plane comes from `protocol`. Every shipped name is kept as it was.

### Four entries side by side

Each example is a catalog entry, the operator's `providers:` line, and the registration that references it. Each
validates as written (`busbar --validate`), and the `the_documented_library_examples_validate` test feeds each one
to it.

**An llm model.** The entry is 1.5.5's, unchanged; only `models:` moved inside `pools:`.

```yaml
# providers.yaml
anthropic:
  protocol: anthropic
  base_url: https://api.anthropic.com
  error_map: {}
```

```yaml
# config.yaml
providers:
  anthropic:
    api_key: { env: ANTHROPIC_KEY }
pools:
  models:
    claude-sonnet:
      provider: anthropic
      upstream_model: claude-sonnet-4-6   # the provider's model ID (it defaults to the model's name)
      max_concurrent: 20
  balanced:
    members: [{ model: claude-sonnet }]
```

**An MCP server.** A registration takes no `api_key` from its entry ([Credentials](#credentials)), so this one
is a keyless public server, as the shipped catalog lists it.

```yaml
# providers.yaml
microsoft-learn-mcp:
  protocol: mcp
  url: https://learn.microsoft.com/api/mcp
```

```yaml
# config.yaml
providers:
  microsoft-learn-mcp:
    api_key: none
tools:
  format: 2
  resource: { authorization_servers: ["https://auth.internal.example"] }
  servers:
    learn:
      provider: microsoft-learn-mcp
      pin: { mechanism: unpinned }
```

**An A2A agent.** The agent is identified by its pinned issuer key; the entry states no credential, as for an MCP
server.

```yaml
# providers.yaml
planner-a2a:
  protocol: a2a
  url: https://planner.vendor.example/a2a
```

```yaml
# config.yaml
providers:
  planner-a2a:
    api_key: none
agents:
  format: 2
  agents:
    planner:
      provider: planner-a2a
      pin: jws_issuer_key
trust:
  agents:
    planner:
      root: { mechanism: jws_issuer_key, key: "MCowBQYDK2VwAyEAwaeFsg2AcaNLErUxrLhnt8SnYLoWai+5JzdzFCWRelI=" }
```

**A decisions model.** The entry states the protocol; the reference does not.

```yaml
# providers.yaml
typesafe:
  protocol: jev
  base_url: https://api.typesafe.ai
```

```yaml
# config.yaml
providers:
  typesafe:
    api_key: { env: TYPESAFE_KEY }
decisions:
  catalog:
    classifier: { description: "Ticket classifier", release_date: "2026-11-19" }
  models:
    classifier:
      provider: typesafe
      upstream_model: classifier-v1
  rate_card:
    classifier: { units: { decision: 1, request: 0, input_tokens: 0, output_tokens: 0 } }
```

### Provider options

A provider entry in `config.yaml` may also set any request header or query parameter its dialect's
API accepts, under the provider's own name, beside busbar's keys:

```yaml
providers:
  openai:
    api_key: { env: OPENAI_API_KEY }
    OpenAI-Organization: org-abc
    OpenAI-Project: proj_1
  vertex:
    api_key: { env: GOOGLE_SA }
    x-goog-user-project: my-gcp-project
  azure:
    api_key: { env: AZURE_KEY }
    api-version: 2024-10-21
```

| Dialect | Names (header unless noted) |
|---|---|
| `anthropic` | `anthropic-version` (`2023-06-01`, `2023-01-01`), `anthropic-beta` (a list or comma-separated) |
| `openai`, `responses` | `OpenAI-Organization`\*, `OpenAI-Project`\*, `api-version` (query; Azure OpenAI) |
| `gemini` | `X-Goog-User-Project`\*, `X-Goog-Quota-User`, `X-Goog-Request-Reason`, `X-Server-Timeout` (whole seconds) |
| `bedrock` | `X-Amzn-Bedrock-Trace`, `X-Amzn-Bedrock-GuardrailIdentifier`, `X-Amzn-Bedrock-GuardrailVersion`, `X-Amzn-Bedrock-PerformanceConfig-Latency`, `X-Amzn-Bedrock-Service-Tier` (sent to `bedrock-invoke` models) |
| `cohere` | `X-Client-Name` |

- Header names match without regard to case. Query names match exactly.
- Any other key that is not one of busbar's provider keys fails startup and `--validate`. The one catalog-level exception is `model_capabilities`, a list of per-model capability rules judged by the models plane (see [Providers: lane capabilities](providers.md#lane-capabilities)). The
  error names the key and lists the names the provider's dialect accepts.
- Credential and auth fields (`Authorization`, `x-api-key`, `api-key`, `x-goog-api-key`, `key`,
  `X-Amz-*`, ...) can't be set this way. Use `api_key` and `auth`. Hop-by-hop fields
  (`Connection`, `Transfer-Encoding`, `Host`, ...) are refused too.
- **Precedence.** A static option is a default. When a caller speaks the provider's own dialect and
  sends the same header or query parameter, the caller's value is used. Names marked \* are forced:
  they select the account that is billed, so the configured value always goes out and a caller's
  value never does.
- A `providers.yaml` catalog entry follows the same rule: it may set options, and any other key
  fails startup, naming the file and the key. A catalog also states endpoints only: `api_key`,
  `allow_private` and `insecure_transport` are refused in it. `busbar-migrate` reports stray
  catalog keys.

### Catalog fields

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `protocol` | string | **yes** (catalog) | n/a | The wire protocol (dialect) the provider speaks, one of the words the loaded planes declare (the models plane: `anthropic`, `openai`, `gemini`, `bedrock`, `responses`, `cohere`, `bedrock-invoke`; the decisions plane: `jev`, `nanojev`, `gemini-decisions`, `openai-decisions`; the streams plane: `openai_realtime`, `gemini_live`; `twilio_media_streams` is a caller-side word, not a provider protocol). The word names the one plane that owns the entry, and a reference never restates it. Required in the catalog unless the owning plane declares exactly one word (`mcp`, `a2a`); there is no default. In a `config.yaml` provider entry an omitted `protocol` falls back to the catalog's value. A word no loaded plane declares leaves the entry inert, and refuses boot once a registration references it. |
| `base_url` | string | **yes** | n/a | Scheme + host (+ optional path prefix). Must start with `https://` for external endpoints. An `http://` URL in the catalog is not blocked at parse time but will be rejected by the SSRF guard on deployment use. Trailing slash is trimmed. |
| `error_map` | map<string, string> | no | `{}` | Maps a provider-specific error **code string** (from the JSON error body) to a canonical disposition class. Valid values: `rate_limit`, `overloaded`, `server_error`, `timeout`, `network`, `auth`, `billing`, `client_error`, `context_length`. An unrecognized class value is a startup error. HTTP-status classification (401→auth, 429→rate_limit, 5xx→server_error, etc.) applies automatically without an `error_map`; this field is only for provider-specific JSON codes. |
| `path` | string | no | Protocol's standard path | Overrides the upstream request path appended to `base_url`. Must begin with `/`. Static, ignores the per-request model. Use when the API version is in `base_url` and the endpoint path differs from the protocol default (e.g. `/chat/completions` without `/v1`). |
| `path_base` | string | no | Protocol's default base | For URL-model protocols: overrides the hardcoded base segment while the per-request suffix is still appended. Must begin with `/`. On **Gemini** it replaces `/v1beta/models` (suffix `/{model}:verb`) to reach Google Vertex AI's `/v1/projects/{project}/locations/{location}/publishers/google/models` layout; on **Anthropic** it enables Claude-on-Vertex (the model moves into a `:rawPredict`/`:streamRawPredict` suffix and the body carries `anthropic_version` in place of `model`). Config-only, no code. |
| `auth` | string | no | Protocol's native auth | The egress auth style: any style word declared by an admitted `kind: auth` plugin, or a `module:` instance name. Core keeps no style-to-plugin table; a word no admitted auth plugin implements is refused with "no admitted auth plugin implements the outbound style `X`; write `module:`". The styles in the shipped catalog are `bearer` (sends `Authorization: Bearer <key>`), `api-key` (sends `api-key: <key>`, for Azure OpenAI), `jwt-bearer` (OAuth 2.0 JWT-bearer, RFC 7523, from a service-account key resolved via `api_key`) and `oauth-client-credentials` (OAuth 2.0 client-credentials, RFC 6749 §4.4; the `api_key` reference resolves to `client_id:client_secret`, exchanged at `token_url` for a bearer); each needs the auth plugin that implements it to be admitted. When unset, each protocol uses its native scheme: bearer for anthropic/openai/responses/cohere, `x-goog-api-key` for gemini, AWS SigV4 for bedrock. |
| `token_url` | string | no | none | OAuth token endpoint for `auth: oauth-client-credentials`, where Busbar POSTs the client credentials for a bearer. Required for that auth; must be https for a public host. |
| `scope` | string | no | none | OAuth scope for `auth: oauth-client-credentials`. Required for that auth. |
| `subject` | string | no | none | JWT-bearer assertion `sub` claim (RFC 7523 §3) for `auth: jwt-bearer`. **Opt-in only**: leave unset for a plain (non-delegated) service account, e.g. the default Vertex AI setup; setting it (to any value) switches a Google service-account grant into domain-wide-delegation/impersonation semantics, so only set it when impersonating a specific principal or when a non-Google IdP's jwt-bearer profile requires `sub`. Ignored for every other auth style. |
| `health` | object | no | none | Active health-probe config. See [Health probing](#health-probing). |

Example entries:

```yaml
anthropic:
  protocol: anthropic
  base_url: https://api.anthropic.com

azure-openai:
  protocol: openai
  base_url: https://myaccount.openai.azure.com/openai/deployments/gpt-4o
  path: /chat/completions?api-version=2024-02-01
  auth: api-key    # sends api-key: <key> instead of Authorization: Bearer

zai-api:
  protocol: openai
  base_url: https://api.z.ai/api/paas/v4
  path: /chat/completions
  error_map:
    "1113": billing
    "1302": rate_limit
```

### Per-provider deployment overrides

In `config.yaml`, a provider entry may selectively override the catalog's `protocol`, `base_url`, `error_map` (merged: deployment entries win per code), `path`, `path_base`, `auth`, `token_url`, `scope`, `subject`, and `health`. The only always-required field in the deployment entry is `api_key` (a secret reference).

### Deployment entry (`providers:` in `config.yaml`)


| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `api_key` | secret reference | Required unless `auth` names the credential instance | n/a | The upstream credential as a secret reference: `{ env: VAR }`, `{ file: /path }`, `{ module: <secret-plugin>, settings: {...} }`, or the bare scalar `none`. Resolved once at boot, **fail-closed**: a reference that does not resolve (unset variable, missing or empty file, unknown module, secret-plugin error) **refuses boot** under `BUSBAR-8020` and fails `--validate` — it never degrades to an empty credential. `api_key: none` declares an upstream that takes NO credential (a local ollama or vLLM, reached under the [destination guard](#advanced)): the lane starts, no auth header is sent, and the health prober skips it. Do not combine `none` with `auth: jwt-bearer` or `auth: oauth-client-credentials`, which mint their token FROM the credential: 1.6.0 does not yet refuse `api_key: none` with `auth: jwt-bearer` or `auth: oauth-client-credentials` at `--validate` or boot (that refusal, BUSBAR-3125, arrives in a later release). For an MCP or A2A registration that binds a credential-holding `identity-providers:` instance through `auth: <instance>`, omit `api_key` from the provider entry. Otherwise supply a reference or explicitly declare `api_key: none` if the upstream is keyless. |
| `protocol` | string | no | Catalog value | Override the catalog protocol. Rarely needed. An omitted value takes the catalog entry's `protocol`, which is required there. |
| `base_url` | string | no | Catalog value | Override the upstream base URL. Must use `https://` for public/external hosts. The scheme check admits plain `http://` for a private or loopback host (e.g. a local Ollama or vLLM instance); the connection itself is still judged by the [destination guard](#outbound), so a private or loopback host also needs `allow_private: true` on the entry, whether the `base_url` is written here or comes from the catalog. Cloud-metadata hosts are blocked regardless of scheme (see SSRF guard). |
| `error_map` | map<string, string> | no | `{}` merged onto catalog | Merged with the catalog's `error_map`; deployment entries win per code. |
| `path` | string | no | Catalog value | Override the upstream path. Must begin with `/`. |
| `path_base` | string | no | Catalog value | Override the URL-model base segment (Gemini or Anthropic), keeping the per-request verb suffix. Must begin with `/`. For Gemini-on-Vertex and Claude-on-Vertex. |
| *provider options* | per name | no | none | Any value the provider's own API accepts in a request header or query parameter, written under the provider's own name directly in the entry (see [Provider options](#provider-options)). |
| `auth` | string | no | Catalog value | The egress auth style: a word declared by an admitted `kind: auth` plugin, or a `module:` instance name (see the catalog `auth` field above). |
| `token_url` | string | no | Catalog value | OAuth token endpoint for `oauth-client-credentials`. |
| `insecure_transport` | object | no | none | `{ accept: plaintext | unverified_tls | [..], reason: "..." }`: this connection's own acceptance. Every dial to the provider's own destination is judged by it, never a dial to another provider in the same plane; a provider that states none is judged by its plane section's acceptance. The same key is a core connection key of an inline registration. The outbound auth binding Busbar opens for the provider's `auth` style (no config block names it) takes it toward the provider's `token_url` too, and only when the provider has one (with no `token_url` that binding dials with verified TLS only, whatever endpoint its style reaches): refused (BUSBAR-3163) when the effective `token_url` is not on a loopback host (127.0.0.0/8, `::1`, `localhost`), and refused when the provider's `auth` names an `identity-providers:` instance (write `insecure_transport` on that instance instead). Never in `providers.yaml`. The credential crosses in clear to loopback alone (see [the plaintext rule](#advancedtls)). `busbar-migrate` writes it for a 1.5.5 provider whose `token_url` is `http://` on loopback, and reports a `token_url` that is `http://` on any other host (BUSBAR-3160). |
| `scope` | string | no | Catalog value | OAuth scope for `oauth-client-credentials`. |
| `subject` | string | no | Catalog value | JWT-bearer assertion `sub` claim (RFC 7523 §3) for `jwt-bearer`. Opt-in. See the catalog `subject` row above; unset means no `sub` claim, the correct default for a plain Vertex AI service account. |
| `health` | object | no | Catalog value | Override the catalog's health probe config. |
| `allow_private` | bool | no | `false` | Lets this provider's `base_url` be a private or loopback address (the destination guard refuses one otherwise), whether the `base_url` is written in `config.yaml` or comes from the catalog; without it a call fails with BUSBAR-5051. Operator consent: refused in `providers.yaml`. Cloud metadata, link-local and open-web addresses stay refused. |
| `allow_metadata_hosts` | list<string> | no | — | **Retired in 1.6.0 and refused** (BUSBAR-3136): cloud metadata is refused for every outbound connection and no configuration admits it. `busbar-migrate` removes it (BUSBAR-3411). |

**Credential format by protocol** (the VALUE the `api_key` reference resolves to):

| Protocol | Resolved credential format | How it's sent |
|---|---|---|
| `anthropic` | API key (`sk-ant-api…`) or OAuth token (`sk-ant-oat…`) | `x-api-key: <key>` for API keys; `Authorization: Bearer <key>` for OAuth tokens. Mode is inferred from the key prefix; both headers are sent if the prefix is unrecognized. `anthropic-version` header is always added. |
| `openai` / `responses` / `cohere` | API key | `Authorization: Bearer <key>` |
| `openai` + `auth: api-key` (Azure) | API key | `api-key: <key>` |
| `gemini` | API key | `x-goog-api-key: <key>` |
| `bedrock` | `ACCESS_KEY_ID:SECRET_ACCESS_KEY` or `ACCESS_KEY_ID:SECRET_ACCESS_KEY:SESSION_TOKEN` | AWS SigV4: signed per request. Region is parsed from the host in `base_url` (e.g. `bedrock-runtime.us-east-1.amazonaws.com`). |

```yaml
providers:
  anthropic:
    api_key: { env: ANTHROPIC_KEY }
  openai:
    api_key: { env: OPENAI_KEY }
  gemini:
    api_key: { file: /run/secrets/gemini-key }
    health:
      mode: active
      interval_secs: 60
  bedrock-us-east-1:
    api_key: { env: AWS_BEDROCK_CREDS }   # ACCESS:SECRET or ACCESS:SECRET:SESSION
```

### Health probing

Active health probing sends periodic probe requests per lane on a shared background scheduler (`busbar-probes`). A succeeding probe marks the lane healthy and clears its failure streak and cooldown (`recover()`); a failed probe marks the lane unhealthy (skipping it in selection) and increments its failure streak until a subsequent probe succeeds.

| Field | Type | Default | Notes |
|---|---|---|---|
| `mode` | string | `none` | Only `active` schedules background probing (probes every lane of the provider on each interval). `none` disables probing (pure passive health from organic traffic). `dead` (dead-only re-probing) is not implemented and behaves the same as `none`. |
| `interval_secs` | integer | `30` | Seconds between active probes. Values below `1` are clamped to `1`. |
| `timeout_secs` | integer | `5` (fixed) | Not currently configurable per provider: the prober enforces a fixed 5-second timeout (`PROBE_TIMEOUT` in `crates/busbar-engine/src/probe.rs`). |

```yaml
anthropic:
  protocol: anthropic
  base_url: https://api.anthropic.com
  health:
    mode: active
    interval_secs: 30
```

A provider declaring `api_key: none` (a keyless local upstream) is not probed regardless of the `health` block: the probe would go out unauthenticated, which says nothing about a lane that never authenticates.

---

## `config.yaml`

### `listen`

```yaml
listen: "0.0.0.0:8080"
listen_insecure_transport: { accept: [plaintext], reason: "TLS terminates at the load balancer" }   # or add `tls:`; a non-loopback listen needs one (BUSBAR-3172)
```

| Field | Type | Default |
|---|---|---|
| `listen` | string (`host:port`) | `0.0.0.0:8080` |

The value is passed directly to `tokio::net::TcpListener::bind`. An invalid or already-bound address is a fatal startup error.

**Connection cap.** `listen` is served by one listener per data worker (each binds the address with
`SO_REUSEPORT`); together they hold at most one cap of connections at once, and `admin_listen` (one
listener) holds its own. The cap is not a setting: it is half of what the process open-files limit
(soft `RLIMIT_NOFILE`, `ulimit -n` / systemd `LimitNOFILE`) leaves past the descriptors open at boot
(each connection may hold one upstream socket while it is proxied); with no open-files limit there is
no cap. Raise the open-files limit to hold more. At the cap later arrivals wait in the kernel's
accept backlog. A connection accepted past the cap is closed without a byte, counted in
`busbar_listener_cap_refusals_total`, logged as a warning (the listener, the peer and the cap), and
the listener backs off before it accepts again (5 ms, doubling to 250 ms; an admitted connection
starts the sequence over). v1.5.5 had no connection cap on `listen` (it held 10,000 idle keep-alive
connections): it bounded requests only (`limits.max_inbound_concurrent`, 8192 data requests in
flight, excess shed with 503), which 1.6.0 keeps: the key counts data requests in flight, and the
admin listener keeps up to 32 more (one per 16 data places, at least 1) so an operator is still
served while data is full.


---

### `tls`

Optional. When present, Busbar terminates inbound TLS natively (and, with
`client_ca`, requires mutual TLS). When **absent**, the listener serves plain HTTP
only as [Listeners without TLS](#listeners-without-tls) allows.

```yaml
tls:
  cert: { file: /etc/busbar/tls/fullchain.pem }  # PEM cert chain, leaf first (secret reference)
  key:  { file: /etc/busbar/tls/privkey.pem }    # PEM private key (PKCS#8 / PKCS#1 / SEC1)
  client_ca: { file: /etc/busbar/tls/ca.pem }    # optional: present = mTLS required
```

| Field | Type | Default |
|---|---|---|
| `cert` | secret reference | (required when `tls` is set) |
| `key` | secret reference | (required when `tls` is set) |
| `client_ca` | secret reference | unset (no client-cert requirement) |
| `client_auth` | `required` or `optional` | `required` (meaningful only with `client_ca`) |

Each value is a secret REFERENCE (the canonical `{ module: <secret-plugin>, settings: {...} }`, or a
shorthand such as `{ file: ... }` that an admitted secret module declares)
resolving to PEM bytes. The same shape configures the admin listener under `admin_tls:` (with
`client_ca` gating admin mTLS; a network-exposed `admin_listen` without `admin_tls.client_ca`
refuses to boot unless `admin_require_mtls: false` is set deliberately). `client_auth: optional` does
not count as admin mTLS, so an exposed admin listener with it is refused the same way.

Certs/keys are loaded once at startup; any missing or unparseable file is a fatal
startup error naming the file. ALPN offers `h2, http/1.1`: a client that offers h2 speaks
HTTP/2, one that offers only http/1.1 is served HTTP/1.1. Rotate certs by replacing
the files and restarting. Full operational guide:
[Inbound TLS and mutual TLS](tls.md).

### Listeners without TLS

The data listener (`listen`) and the admin listener (`admin_listen`) are judged each on its own:

| The listener | Without TLS |
|---|---|
| Bound only to a loopback address: `127.0.0.0/8`, `[::1]`, or an IPv4-mapped loopback (`[::ffff:127.0.0.1]`) | Boots. It serves this host alone, so it needs no acceptance; the boot logs one warning line for it, naming its key and that it serves in the clear to this host only. |
| Any other address: `0.0.0.0`, `[::]`, a private or link-local address, or a host name | Refused (BUSBAR-3172) unless its acceptance is written beside it with a reason. |

Loopback is judged on the address the listener binds. A host name is never loopback by its spelling, not
even `localhost`: the listener resolves a name through the host's resolver when it binds, so write
`127.0.0.1:8080` or `[::1]:8080` to bind loopback. To serve a network listener in the clear deliberately
(TLS ends at a load balancer in front of it, for example), write its acceptance:

```yaml
listen_insecure_transport: { accept: [plaintext], reason: "TLS terminates at the load balancer" }
admin_listen_insecure_transport: { accept: [plaintext], reason: "<deployment-specific justification>" }
```

The reason is required (one printable line, at most 256 characters, not the `<why>` placeholder) and
`plaintext` is the only word a listener accepts. A listener with TLS takes no acceptance: writing both is
refused. The acceptance is file-only; the Store overlay cannot set it, and an overlay that sets TLS makes a
file acceptance inert (the boot warns that it can be removed). Each listener served in the clear under an
acceptance prints an error banner at boot and writes a `config.insecure_transport_accepted` audit row with
resource `listener:<setting>:accept=plaintext`. An acceptance on a loopback listener is honoured the same
way.

The acceptance never implies admin mTLS: a network-exposed `admin_listen` without `admin_tls.client_ca`
still refuses to boot unless `admin_require_mtls: false` is set (BUSBAR-3130).

The upgrade from 1.5.5 writes the acceptance for each listener 1.5.5 served to the network without TLS; see
[Listeners without TLS](migration-1.6.md#listeners-without-tls) in the migration guide.

---

### `auth`

Front-door identity for the data plane plus the admin chain and role policy.

**Define once, reference by name.** Every identity provider is DEFINED once in the top-level
`identity-providers:` map (`name -> {module, settings, max_admin_scope, browser_login}`) and
REFERENCED BY BARE NAME from `auth.chain:`, `auth.admin_auth:` and `auth.role_bindings:`. One IdP that
serves both planes is therefore configured ONCE. Under the retired grammar it had to be written
inline in both chains, and nothing stopped the two copies from drifting. The built-ins `keys` (the
signed-key verifier) and `admin-tokens` (the operator credential) are referenced bare and need a
definition only when they carry config.

Static token allowlists do not exist: every caller carries either a minted signed key or an IdP
credential a chain provider verifies.

Developers can present an IdP bearer token to `POST /auth/token` to self-serve a budgeted key.
The exchange uses the verifier in `auth.chain`. A provider whose native auth plugin declares login
can also serve hosted sign-in on the `GET /auth/token` page: give it a `browser_login` block (see
the `identity-providers:` table below). See [Token exchange (self-serve keys)](token-exchange.md).

The examples with `keys` require a Store, a signing key, and an admin mint credential.
Set `ADMIN_TOKEN_SHA256` to the SHA-256 digest of the admin token in 64 lowercase hex digits.
The default distribution includes the `admin-tokens` plugin. Install its signed tarball if your
build omits it. [Getting started](getting-started.md#install-and-run)

```yaml
plugins: { enabled: true }                       # install the signed auth plugin in plugins.dir
identity-providers:
  admin-tokens: { module: admin-tokens, settings: { sha256: "${ADMIN_TOKEN_SHA256}" } }
  sso:
    module: oidc                                          # a `kind: auth` plugin with inbound verification
    settings: { issuer: "https://login.example.com/<tenant>/v2.0", audience: "<audience>" }
    # max_admin_scope:                                    # PER-PROVIDER admin ceiling:
    #                                                     # `read-only` | `full` ONLY.
    #                                                     # OMITTED = read-only (most restrictive)

auth:
  signing_key: { file: /run/secrets/busbar-signing.key }  # REQUIRED with `keys`; busbar --generate-signing-key
  chain: [keys, sso]                                      # bare PROVIDER NAMES
  admin_auth: [admin-tokens, sso]
  role_bindings:
    sso:
      growth-eng: { allowed_pools: [fast], group: growth }
      platform:   { group: acme, admin_scope: full }      # allowed_pools omitted = NO pools (write ["*"] for all)
```

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `signing_key` | secret reference | **when `keys` is in the chain** | none | The ed25519 key Busbar signs + verifies virtual-key tokens with, as a secret reference (the canonical `{ module: <secret-plugin>, settings: {…} }` form, or a shorthand an admitted secret module declares; never an inline literal). Fleet-shared (every node verifying the same tokens resolves the same key). **Required whenever the data-plane chain names the built-in `keys` verifier**; its absence there fails `--validate`/boot. Busbar does **not** auto-generate one. Generate a key with `busbar --generate-signing-key`. Rotating it revokes every outstanding key. |
| `signing_keys_verify_only` | list of secret references | no | `[]` | At most 2 older delegate-signing keys, each parsed like `signing_key`. A delegated credential (`bbd_...`) verifies against `signing_key` plus these; minting uses `signing_key` only. Refused at load when a key equals `signing_key`, when more than 2 are listed, or when `signing_key` is absent. Used for rotation (see [Rotating the signing key](#rotating-the-signing-key-with-delegated-credentials)). |
| `chain` | list of provider NAMES | **yes** | none | The ordered DATA-PLANE authentication chain: the **sole** authority over whether a data-plane request needs a credential (the admin token never gates the data plane; see the axis note below). Each entry is a bare NAME: a built-in (`keys`, or `anonymous` for callers presenting no credential) or a key of the top-level `identity-providers:` map. A name that is neither is a **hard startup error** (fail-closed: never a silently-skipped identity provider). An empty chain, or a config with no `auth:` block, is refused at boot: an open relay is written explicitly as `chain: [anonymous]`, granted under `role_bindings.anonymous`. When the chain names `keys`, a **usable admin mint path** must exist (an `admin-tokens` provider with its `settings`, or an admin provider granting `full`). Otherwise no virtual key could ever be minted and the data plane would reject every request, so it is a **hard startup error**. A configured auth plugin that cannot be loaded (missing/untrusted tarball, wrong kind, `plugins.enabled: false`, or an ABI failure) is likewise a **hard startup error**. |
| `admin_auth` | list of provider NAMES | no | `[admin-tokens, keys]` | The chain gating `/api/v1/admin/*`, same bare-name references as `chain`. The `admin-tokens` provider carries the operator credential as the SHA-256 of the admin token in its `settings` (`settings: { sha256: "<64 lower-case hex>" }`). `[]` is refused at boot: there is no open admin posture. |
| `role_bindings` | map | no | `{}` | Role policy, NESTED BY PROVIDER NAME: `role_bindings.<provider>.<role> -> { allowed_pools?, group?, admin_scope?, verbs?, allow_caller_credential? }`. Keying by NAME (not by the backing plugin's own name) is what lets two named providers share one module and still hold independent grants. See below. |
| `key_ttl` | duration string | no | `90d` | The lifetime of a key minted by the self-serve token exchange (`POST /auth/token`): the key expires `key_ttl` after it is minted. Read at every apply/reload. |
| `require_if_match` | bool | no | `false` | When `true`, a guarded config mutation through the admin API that carries no `If-Match` header is refused `428` (`precondition_required` / `if_match_required`, RFC 6585). Absent or `false` accepts a missing `If-Match`. `auth.policy.require_if_match` is not a key: it is refused as an unknown field. |

**The `identity-providers:` definition map.** `name -> { module, settings?, max_admin_scope?, browser_login? }`.

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `module` | string | **yes** | n/a | Which `kind: auth` plugin (or built-in) backs this provider: the built-in `keys` / `admin-tokens`, or a `kind: auth` plugin name/alias. The SAME module may back SEVERAL named providers (different issuers, different ceilings). The NAME is the instance. |
| `settings` | map | no | `{}` | The module's own opaque config, pushed verbatim (SecretRef-typed values resolve first). |
| `max_admin_scope` | string | no | `read-only` | This provider's ADMIN ceiling, regardless of what `role_bindings` grants. The accepted tokens are exactly `read-only` \| `full`; any other value (including `none`) is an unknown scope token, but the value is checked only when an `auth.chain` or `auth.admin_auth` entry names this provider: then `--validate`/boot refuse it, and on a provider no chain names it is not checked. OMIT the key to get the MOST RESTRICTIVE default (`read-only`). There is no lower ceiling to write. The built-in `admin-tokens` operator credential is exempt (full by definition). `full` from an external IdP is always an explicit opt-in. To give a provider NO admin authority at all, leave this omitted and grant no `admin_scope` under its `role_bindings`. |
| `token` | n/a | no | n/a | The 1.5 operator credential. Refused in 1.6.0: the operator credential is the `admin-tokens` provider's `settings: { sha256: ... }` (`busbar-migrate` converts it). |
| `browser_login` | map | no | none | Serves hosted sign-in for this provider at `/auth/token`. A configured block, including `{}`, adds a button to the `GET /auth/token` page: a redirect sign-in for a plugin that declares one (GitHub, OIDC), whose identity provider returns the browser to `<public_url>/auth/token`. A provider whose plugin offers a credential login (a username and password form), such as LDAP, gets that form at `/auth/token`; Busbar forwards only those two fields to the plugin. It needs top-level `public_url` set to an absolute `https` URL with no user info (`http` only for a loopback host: 127.0.0.0/8, `::1`, `localhost`). It is refused without `auth.signing_key` (the login cookie, the sealed plugin state and the attempt limiter are keyed from it on every node). A redirect sign-in sends the browser only to the origin of the authorization endpoint the provider's settings name (`authorize_base`, `authorization_endpoint` or `authorize_url`; `https`, or `http` only on a loopback host: 127.0.0.0/8, `::1`, `localhost`); no other setting (an OIDC `issuer`, which is not an authorization endpoint, `api_base`, a token endpoint, `jwks_url`) qualifies, so an OIDC provider names its `authorization_endpoint`, and an authorization URL on any other origin is refused (502) and audited. Boot and reload are refused when `public_url` breaks that rule, when `auth.signing_key` is unset, or when the provider's native auth plugin declares no login; the message names `identity-providers.<name>.browser_login` and carries its code: BUSBAR-3179 (`public_url`), BUSBAR-3182 (`auth.signing_key`), BUSBAR-3178 (the plugin or its instance cannot serve the login). A redirect provider whose settings name no authorization endpoint (for GitHub, set `authorize_base` explicitly) refuses neither: that login is left unserved, warned under BUSBAR-3177 at boot, on reload and by `--validate`. Omit the block for a verifier-only provider. `max_failures` (1..=100) and `failure_window` (1m..=24h) override `auth.login_limits.per_account` for this provider's credential form. The 1.5.5 upgrade moves legacy `client_id` and `client_secret` into the provider's `settings`. |

**Where did `auth.upstream_credentials` go?** To `pools.upstream_credentials`: whose credential reaches the provider is a ROUTING property, not an inbound-auth one. See [`pools`](#pools).

**Token extraction order (data plane):** `Authorization: Bearer`, then `x-api-key`, then
`x-goog-api-key`. Blank values are treated as absent.

**Three orthogonal axes.** Data-plane admission, admin-API access, and governance
enforcement are independent, each with one local source of truth:

- **Data-plane admission** is decided **solely** by `auth.chain`, for every plane alike (LLM, MCP,
  A2A, decisions, streaming; no plane carries an auth rule of its own): `[anonymous]` = open, the
  caller presenting no credential admitted as the principal `anonymous` and granted exactly what
  `role_bindings.anonymous` names; `[keys]` = a virtual key is required and resolved, an IdP/plugin
  chain requires that IdP. `[]` names no verifier and is refused at boot on every plane. Nothing
  else, in particular **not** the admin token, decides whether a data-plane request needs a
  credential.
- **Admin-API access** is decided **solely** by `auth.admin_auth`; it gates `/api/v1/admin/*` and
  never touches the data plane. Minting lives behind it simply because mint is an admin endpoint.
- **Governance enforcement** is automatic: it applies to whatever principal-with-group the chain
  resolved, `anonymous` included (its binding's group, budget and pool), on every plane.

This makes **"protected admin API + open (anonymous) relay for users"** expressible: set
`chain: [anonymous]` with a scoped `role_bindings.anonymous` and an `admin_auth` operator credential.
Every plane serves it. A plane that keeps state per caller (MCP sessions, A2A tasks) keys the
anonymous caller's state by the server-issued handle (the `Mcp-Session-Id`, the task id), never by
the shared principal: a session or task is reached only by presenting its id, a foreign id is `404`,
and nothing lists state across anonymous callers.

**Bedrock ingress.** Native Bedrock SDK clients authenticate with AWS SigV4. Mint a key with
`"issue": ["sigv4"]`; the response includes
`"issued": [{"kind": "sigv4", "public_id": ..., "secret": ...}]`, the access key id and secret
access key (the secret shown once). Busbar verifies the inbound SigV4 signature natively
(including body-hash integrity), then applies the key's group limits and pool ACL.

#### Browser origins and auth responders

A responder installed as `cors` can run on the data chain alongside the key verifier. The following fragment assumes that such a responder has been installed and configured to allow the application's exact origin:

```yaml
auth:
  chain: [cors, keys]
```

The responder supplies headers or answers the browser's OPTIONS preflight. It confers no identity or grant. On a plane route, the actual response needs the allowed origin even for a missing key (401) or a rate refusal (429), so browser JavaScript can read the status. An origin outside the allowlist gets no CORS permission. Core's reserved credential routes are outside this response handling: mint a browser delegate on the application backend. The integration build provides this interface for installed responders. It does not bundle a CORS plugin.

#### `auth.policy.delegated_mint`: delegated credentials

Lets a principal delegate a strict subset of its own authority as a Busbar-signed, short-lived, self-contained token (`bbd_...`). A delegate is a signed token, never a stored key: minting writes nothing, so nothing here counts live delegates. This block is the policy only; `enabled` gates the delegation endpoint and the host ops. Off by default.

| Key | Type | Default | Meaning |
|---|---|---|---|
| `enabled` | bool | `false` | Gates the endpoint and the ops. |
| `principals` | `{groups, labels, ids}` | empty | Who may delegate. Empty with `enabled: true` is refused at load (nobody could delegate). |
| `max_ttl` | duration | none | Longest delegate TTL. Required when `enabled`; above `24h` is refused at load; also clamped by `auth.policy.max_ttl`. |
| `max_depth` | integer | `1` | Longest chain. `1` means a delegate cannot delegate; `1` to `3`, else refused at load. |
| `require_ceiling` | bool | `false` | If enabled, mint refuses every request in this build because token-specific ceilings cannot be enforced. |
| `max_ceiling_micros` | integer | none | Accepts a positive policy bound. Mint currently refuses every requested token ceiling. Use the root key's budget group for a per-run limit. |
| `rate` | `{max, window}` | `{max: 10, window: 1m}` | Mints per principal per window, counted per node; `window` is a duration. |
| `instances` | map | empty | Host-op callers, each key a loaded plane instance (else refused at load). No per-instance keys exist yet; any key under an instance is refused. Absent: no plane may mint. |

A reload is validated by the same rules. A reload that turns `enabled` off stops new mints at once and leaves live delegated tokens valid until they expire (`exp`) or are revoked.

A delegated token stands on its root key. It never carries admin authority: it is refused on every admin route and at `/auth/token`. A streamed answer or a WebSocket session opened on a delegate ends at the token's expiry (`exp`), or at the root key's expiry when that is earlier, and ends when its node observes that the root key was revoked, disabled, rotated or deleted. The writing node observes the change immediately. Peers apply it on their next successful credential refresh and keep the last confirmed state if a refresh fails.

##### Rotating the signing key with delegated credentials

Three steps; no delegate fails in any step, including a fleet that is mid-rollout:

1. Add the NEW key to `auth.signing_keys_verify_only` on every node.
2. Swap: put the new key in `auth.signing_key` and the OLD key FIRST in `auth.signing_keys_verify_only`, on every node. Applying it re-seals, under the new key, the state the store keeps sealed under the old one (recoverable credentials, the deployment keyset row, the core issuer's kept signing key). When the re-seal is complete, one node logs `auth.signing_key rotation complete: every state the store kept sealed under the previous key is re-sealed under the current one; ...`. If a node logs BUSBAR-8024 (re-seal pending) instead, apply the same configuration again.
   When the core issuer serves, also restart each node after the swap: the issuer reads its keys at boot. The kept signing key is re-sealed at that boot, and the clients, codes and tokens the issuer stores are re-sealed by its sweep, which runs once a minute. Each node logs `every record the issuer keeps is sealed under the current auth.signing_key` when it has found nothing left under the old key; until every restarted node has logged it, keep the old key listed.
3. After `delegated_mint.max_ttl` has passed, and once that line was logged (and the issuer's by every node, when it serves), remove the old key from `auth.signing_keys_verify_only`.

A configuration that removes `auth.signing_key`, or replaces it without naming the old key FIRST in `auth.signing_keys_verify_only`, or removes the old key before the re-seal is complete, while the store holds state sealed under the old key, is refused with BUSBAR-8040 and the running keys are unchanged: that state would be lost. Rotating `auth.signing_key` still revokes every stored `bbk_` key.

After a signing-key compromise, rotate in two applies minutes apart, not `delegated_mint.max_ttl` apart:

1. On every node, put the new key in `auth.signing_key` and the leaked key FIRST in `auth.signing_keys_verify_only`, and apply it. Wait for the re-seal to complete: one node logs `auth.signing_key rotation complete: ...` (if a node logs BUSBAR-8024 instead, apply the same configuration again).
2. Only after EVERY node has applied step 1 and no node has logged BUSBAR-8024 since, remove the leaked key from `auth.signing_keys_verify_only` on every node, and apply it at once. Do not wait for `delegated_mint.max_ttl`.

The exposure is the length of the re-seal: between the two applies the leaked key is still a verify-only key, and a verify-only key verifies every delegated token signed with it, so whoever holds the leaked key can mint delegates the fleet accepts until step 2. Removing the leaked key in one apply instead is refused (BUSBAR-8040), because the state sealed under it would be lost. After step 2 every delegated token signed by the leaked key is refused, every stored `bbk_` key is revoked and must be minted again, and callers mint new delegates. The endpoints and their refusal codes are in [delegated credentials](delegated-credentials.md).

#### `auth.role_bindings`: provider-scoped role policy

A role asserted by an identity provider earns exactly what the binding under THAT provider NAME
grants, nothing else: `ad.platform` and `sso.platform` are distinct grants, and a provider can never
ride another provider's binding. An unbound role grants nothing (fail closed). Because the nesting key
is the provider NAME (not the backing module's name), two named providers may share one `module:` and
still hold independent grants.

| Field | Notes |
|---|---|
| `allowed_pools` | DATA-PLANE grant: pools this role may target. See the grant rule below: `["*"]` = every pool, `[]` = none, a list = those pools. |
| `allowed_<root term>` | PLANE grant: the names of a plane's items this role may use. The key is `allowed_` plus the plane's root term exactly as the plane declares it, never with an `s` appended: `allowed_pools`, `allowed_tools`, `allowed_agents`, `allowed_decisions`, `allowed_streams`. Any other spelling (`allowed_streamss`, `allowed_mcp_servers`, `allowed_tool`) is refused. A list = those items, `["*"]` = every item of that kind, `[]` = none. The plane's own documentation names its kinds. |
| `allow_caller_credential` | 1.6.0. The CALLER-CREDENTIAL grant (BYOK): the member sets whose members are `upstream_credentials: passthrough` this role may use, bringing its own provider key; `["*"]` = every such set. A passthrough member set is reached by this grant ONLY (no `allowed_<root term>` list reaches it), judged by the ordinary reach check before any credential is read, so a keys- or plugin-verified principal with the grant is admitted, limited, attributed and audited as itself. The caller presents its key on the ONE carrier assembly fixed for the member: the first head field the provider's protocol declares for it (its plane's `D_PROTOCOL_CALLER_CARRIER`, in preference order) that no reader of the seat's gate reads: no position of the data chain (a cookie carrier takes the field `cookie`; a position whose image declares no carrier may read anything, so no passthrough member is admitted beside it), nor the `keys` member's carriers, nor `authorization` when `auth.signing_key` opens core's ticket verifier (which reads it). On an open relay (`chain: [anonymous]`) nothing reads `authorization`, so a protocol declaring it carries the caller's key there (the 1.5.5 recipe); `--validate` prints it. A plane may not declare `cookie`, `proxy-authorization` or the admin token carrier as such a field, nor the grant kind `caller_credential` as its own (BUSBAR-3186). A credential the chain consumed is never sent upstream: a passthrough member whose every declared carrier the chain reads is refused (BUSBAR-3414), as is one whose protocol declares none (BUSBAR-3413), a member set mixing passthrough members with other sources or providers (BUSBAR-3415), a passthrough set whose `on_exhausted` fallback leads to a set that is not a passthrough set of the same provider and carrier, or another set whose fallback leads into a passthrough set (BUSBAR-3184), and a name here that is no passthrough member set, or any grant in a configuration resolved with no admitted plane (BUSBAR-3416). `["*"]` is the list's only entry or absent. Absent = none. A virtual key states the same grant under the same word on `POST /keys` and `PATCH /keys/{id}` (a name that is no passthrough member set of the running configuration is a `400`, BUSBAR-3188); `auth.policy.mint_ceilings.<role>.allow_caller_credential` caps what a minter holding that role may mint of it. A ceiling caps grants only once it states a grant field: naming `allow_caller_credential` in a role's ceiling makes that ceiling cap EVERY grant (a kind it does not name is then capped at none), and a ceiling that states other grant fields but not this one caps it at none. A minter holding `key.create` under no ceiling, or under one that states no grant field, may mint this grant, as it may any plane grant: the grant lends only the caller's OWN provider key. A grant naming a set that is later deleted grants nothing; a set created again under that name is reached by it again, as a plane grant's names are. Busbar cannot tell a key-level `429` from a provider-wide one, so a `429` on a passthrough member is read as the caller's and its breaker records nothing: a set of passthrough members never backs off on `429`. The 1.5.5 upgrade writes `["*"]` on the `anonymous` binding it writes for a `chain: []` open relay (BUSBAR-8014 at every boot). Pricing: a passthrough unit is metered and limited as any other and priced as configured (the operator's rate), pending a product ruling. |
| `group` | The `groups:` bucket this role's principals charge through. Absent = no group (authed + unlimited). With several bound groups the first in role order wins. |
| `admin_scope` | The admin authority this role grants: `read-only` \| `full` (see [admin-api.md](admin-api.md#authentication--scopes)). Absent = none. A principal holds the highest scope its bound roles grant, then the asserting provider's `max_admin_scope` ceiling caps it (a `read-only` ceiling, which is the default and the recommended posture for an external IdP, reduces a `full` grant to `read-only`). Omitting `admin_scope` here is how a role gets no admin authority at all. |
| *the role `"*"`* | 1.6.0. Binds the principals 1.5.5 admitted with no grant: a principal that asserts no roles, and, when the provider's table binds no other role, every principal the provider identifies. It grants what its fields state, like any role. A principal whose roles a named binding grants is judged by those alone; one asserting only roles the table does not name is still refused. 1.6.0 refuses a signed-in principal no binding grants (401), so the 1.6.0 upgrade writes `"*": { allowed_pools: ["*"] }` (every pool, no budget) for each data-plane provider whose users 1.5.5 admitted that way, with a warning: it keeps 1.5.5's access and is yours to tighten or remove. Every migrated key and binding keeps `allowed_pools` as it had it, or gets `["*"]` when it had none (see the grant rule below). |
| `verbs` | 1.6.0. The PER-VERB admin allow-list this role grants: `"*"` (every verb, exactly `admin_scope: full`) or a list of admin operation names from the closed verb table, e.g. `[get_keys, post_keys, get_ledger_totals]` (the snake-case operation names of the [admin API](admin-api.md), the 1.6.0 verbs by their own names). A named verb is admitted whatever scope it needs; any verb the list does not name is `403 forbidden`, the same answer a missing scope gets. `admin_scope` stays the 1.5.5 shorthand beside it (`read-only` = every read, `full` = every verb), and a principal holds the UNION of both across its bound roles. The provider's `max_admin_scope` caps a named verb as it caps `admin_scope`. Absent = only what `admin_scope` grants, as in 1.5.5. Any other shape, or a name the table does not declare, fails `--validate`/boot. |

**The grant rule (deny by default: one judgement for every plane and every kind, applied to keys and role bindings alike).**

1. A key or role binding reaches only what it is granted. Each plane has one grant, `allowed_<root term>` (the plane's root term exactly as it declares it, never pluralised: `allowed_pools`, `allowed_tools`, `allowed_agents`, `allowed_decisions`, `allowed_streams`; any other spelling is refused): a list names those items, `["*"]` is every item of that kind, and `[]` or an absent key is none.
2. A key or binding that states no `allowed_*` reaches nothing. Restricting or granting one kind never opens another.
3. `"*"` is legal only as the sole member of a list, and no item of any kind may be named `*` (the configuration is refused).
4. Roles union per kind: a role adds only the kinds it states.
5. A plane installed later is reachable by no existing key until a grant names it.
6. When a plane needs two kinds for one action (a tool call needs both the server and the tool), its one list must name both (`allowed_tools: [github, github_search_code]`).

To give a key a whole kind, write it: `allowed_pools: [fast]` with `allowed_agents: ["*"]`.

Admin access is therefore EITHER a role's `admin_scope` (through an identity provider named in `admin_auth`)
OR the `admin-tokens` operator token. The admin chain is live-mutable over the API
(`PUT /api/v1/admin/admin-auth`) with an anti-lockout guard; see the [Admin API guide](./admin-api.md).

#### identity-provider plugins

Any `identity-providers:` definition whose `module:` is not a built-in (`keys` / `admin-tokens`) is a
**`kind: auth` plugin**: an identity provider loaded in-process at boot over the signed plugin ABI,
the same trust and loader path as store and secret plugins (see
[plugins.md](plugins.md#auth-plugins-kind-auth)). Install it like any other plugin: set
`plugins.enabled: true`, drop the signed tarball in the plugins directory, define the provider under
`identity-providers:`, then name that provider in `auth.chain:` / `auth.admin_auth:`. Its `settings:`
map is passed to the plugin as its config. A plugin that declares inbound verification (`M_VERIFY`)
verifies callers in the chain. A plugin that declares login (`M_LOGIN`) also serves hosted sign-in
when the provider has a `browser_login` block.
For GitHub hosted login, set `authorize_base` in the provider's `settings:` explicitly, even to its
default `https://github.com`: a redirect login needs its authorization endpoint's origin declared
there (`authorize_base`, `authorization_endpoint` or `authorize_url`), and without it that login is left unserved
with a warning naming `authorize_base` (BUSBAR-3177); boot and reload go on. An OIDC provider likewise
sets `authorization_endpoint`: its issuer is not an authorization endpoint, so a provider that names
only its issuer is left unserved the same way.

Role policy is nested under the **provider NAME you chose** in `identity-providers:`, the definition
key, not the plugin's own runtime `name()`. That is what lets the same plugin back two providers with
independent bindings and independent `max_admin_scope` ceilings.

With a bearer-token verifier, the caller presents an IdP-issued token as
`Authorization: Bearer <token>`. The plugin validates it and asserts roles, which Busbar maps
through `role_bindings.<provider>` to pools, limits, and an optional admin scope capped by that
provider's `max_admin_scope`.

Each auth plugin defines its own `settings:` (issuer, audience, claim mapping, and so on) and ships its
own setup guide. Provider-specific setup, such as an SSO provider's portal walkthrough or a claim-to-role
mapping, belongs to that plugin's own documentation, not to this reference. What core owns is the
contract: the `module:` and `settings:` of the definition, the `role_bindings.<provider>` keyed by the
**provider NAME**, and the `max_admin_scope` ceiling. A role a plugin asserts binds only when the
`role_bindings` key matches the role string exactly as the plugin asserts it; an unmatched role is a
silent no-match, not an error.

```yaml
plugins: { enabled: true }                      # the auth plugin's tarball is in plugins.dir
identity-providers:
  admin-tokens: { module: admin-tokens, settings: { sha256: "${ADMIN_TOKEN_SHA256}" } }
  sso:                                          # the provider NAME
    module: oidc                                # the `kind: auth` plugin
    settings:                                   # the plugin's own settings
      issuer: "https://login.example.com/<tenant>/v2.0"
      audience: "<audience>"
    # max_admin_scope omitted ⇒ read-only, the most restrictive ceiling; with no
    # `admin_scope` in the role_bindings below, SSO grants no admin authority at all.
auth:
  signing_key: { file: /run/secrets/busbar-signing.key }
  chain: [keys, sso]                            # bare provider NAMES
  admin_auth: [admin-tokens]
  role_bindings:
    sso:                                        # keyed by PROVIDER NAME
      "<role-the-plugin-asserts>": { allowed_pools: [fast], group: engineering }
groups:
  engineering:
    limits:
      - { budget: 200000, per: month }
```

---

### `groups`

The ONE limit tree. A group is a named enforcement bucket: an ordered list of generic limits plus
an optional `parent` forming an acyclic chain (any depth). Keys are pure auth and carry no limits;
a key binds to at most one group at mint, and every request walks the chain UP through `parent`,
enforcing EVERY limit of EVERY group (AND, atomically, all-or-nothing charging).

```yaml
groups:
  acme:
    limits:
      - { requests: 500, per: minute }
      - { budget: 1000000, per: month }
  growth:
    parent: acme
    limits:
      - { requests: 50, per: minute }
      - { budget: 200000, per: month }
  bob:
    parent: growth
    enabled: true                    # false = freeze this group (and every descendant's traffic)
    limits:
      - { requests: 10,   per: minute }
      - { requests: 1000, per: day }
      - { concurrent: 5 }            # no `per` = instantaneous in-flight cap
```

| Field | Type | Default | Notes |
|---|---|---|---|
| `parent` | string | none | The parent group; must exist; the chain must be acyclic (validated with paste-ready fixes). Any depth. |
| `enabled` | bool | `true` | `false` FREEZES the group: every request charging through it (its own keys and every descendant's) is rejected with a 403 naming the group, while its usage history is kept. |
| `limits` | list | `[]` | Each entry has exactly ONE metric key: `requests`, `tokens`, or `budget` with a required `per:` window (`minute` \| `hour` \| `day` \| `month` \| `total`), or `concurrent` with NO `per:` (instantaneous). An optional `pool: <name>` on a windowed metric scopes the limit to that pool's traffic (see below); the pool must exist. A metric repeated for the same window + pool scope keeps the most restrictive amount. A `budget` limit also takes `on_exhaust`/`downgrade_to` and `on_exhaustion: finish` (see below). |
| `child_default` | `{ limits: [...] }` | none | The limit template stamped onto any CHILD group auto-provisioned under this one (see below). Provisioning-time only: it never affects THIS group's own enforcement. |

**Metric semantics:**

- **`requests`** is precise: the counter increments synchronously at admission. Rejection: 429
  naming the bucket (e.g. `group 'bob': requests per minute`) with `Retry-After` to the window
  roll (`total` never rolls, so no header).
- **`tokens`** is best-effort post-paid: tokens land after each response, so the cap blocks the
  NEXT request once the ledgered total crosses it. Rejection: 429 + `Retry-After`.
- **`budget`** derives at admission from the bucket's exact class ledger and dated rate-card history,
  including fee units. The `budget` amount is in MINOR units: hundredths of the abstract cost unit
  the card is priced in (cents when you price in dollars), so `budget: 5000` is 50 cost units. Rejection: the vendor's native
  quota status (429 for most protocols; Bedrock's quota shape is 400-class), naming the bucket.
  A `budget` is a HOLD at the price of the member Busbar routes to. A request runs in this order:
  the plane reads it, Busbar verifies the caller, approves its grant (and runs its hooks), CHOOSES the
  member it will dial first, admits it, then carries it. At admission the request holds its expected
  usage (the plane's [`expected_units`](#reserved-settings-busbar-owns), rounded up) priced at that member's rate, on
  every `budget` of its chain: spent + every hold in flight + this hold must fit the amount, or the
  request is refused (or downgraded, below) before anything is dialled. When the walk falls back to
  another member, the hold is re-held at that member's price (topped up or released); a fallback whose
  hold does not fit is refused with the budget's code and that member is never dialled. A walk that
  cannot know its member before the call holds the price of its dearest candidate. The hold is given
  back when the request's usage is posted, and the actual usage is what is billed. With no
  `expected_units` nothing is held and the budget is settle-only. A principal whose chain carries a
  `budget` is refused `409 unpriced_class` for a member whose usage the card cannot price (its plane
  has no card, the card has no entry for it, or no price for an expected thing): unpriced usage is
  never held or billed at nothing. A principal with no `budget` is served and its unpriced usage is
  recorded, not billed.
- **`concurrent`** is an in-flight gauge: incremented at admission, released when the response
  stream completes. Rejection: 429, no `Retry-After`. Takes no `pool:` (the gauge is per group).

**Pool-scoped limits (`pool:`).** A windowed limit may carry `pool: <name>`, making it account and
enforce per `(group, pool)` instead of group-wide, the per-tier budget split:

```yaml
groups:
  dev-team:
    limits:
      - { budget: 5000, per: month, pool: frontier }   # expensive tier: its own bucket
      - { budget: 5000, per: month, pool: value }      # cheap tier: its own bucket
```

Each pool-qualified limit gets its own ledger bucket (`group:<name>@<window>#<pool>`): exhausting
the `frontier` budget blocks only requests dispatched through `frontier` (the rejection names the
pool), while `value` traffic still admits against its untouched bucket. Group-wide limits (no
`pool:`) still count ALL traffic, and everything ANDs across the chain as usual. Token accrual and
non-2xx refunds mirror the admission exactly: they touch only the buckets the request's pool
charged. The named pool must exist in `pools:`. A dangling qualifier fails validation (it would
be an unenforced budget).

**Budgets that teach (`on_exhaust: downgrade`).** A pool-scoped `budget` limit may declare what
its exhaustion does instead of refusing:

```yaml
groups:
  dev-team:
    limits:
      - { budget: 5000, per: month, pool: frontier,
          on_exhaust: downgrade, downgrade_to: value }   # exhausted → reroute, don't refuse
      - { budget: 5000, per: month, pool: value }
```

When the frontier budget runs dry, a frontier request is **re-admitted and dispatched through
`value`**. The caller's expensive calls get cheaper, not blocked. The charge lands on the
effective pool's buckets (accounting follows the traffic), the key's pool ACL is re-checked on
every hop (a downgrade can never route a key into a pool it may not use: a denied hop falls back
to the plain quota rejection), and cascades are cycle-bounded. Absent (or `on_exhaust: block`),
exhaustion rejects with the vendor's quota status, today's default. `downgrade` requires
`downgrade_to:` naming a different existing pool, a `pool:` scope, and the `budget` metric (all
validated at the door).

A budget is dry for the downgrade when what is spent plus what requests in flight hold reaches its
amount; the request is then re-routed before its member is chosen, and holds at the price of the member
chosen in `value`. A request whose own hold does not fit a budget that is not dry is refused with the
vendor's quota status naming the budget and its `downgrade_to` (it is not re-routed after its member
was chosen); so is a fallback whose re-held price does not fit.

**Live sessions and streams (`on_exhaustion`).** A budget is a hard ceiling for a SESSION or
STREAM unit: a realtime voice session, a WebSocket session, a held stream. At each usage report
the unit's priced usage is checked against every budget limit of every group in the key's chain
(a pool-scoped limit only for that pool's traffic); when the usage dries one, the unit is cut at
that checkpoint, so it overshoots by at most one usage report, and what it used is metered and
settled. A request unit (a plain request, a streamed completion) is never cut this way: it was
admitted exactly and finishes, as in 1.5.5. A budget limit may opt its sessions out:

```yaml
groups:
  support:
    limits:
      - { budget: 20000, per: month }                          # dry → live sessions are cut
      - { budget: 5000, per: day, on_exhaustion: finish }      # dry → live sessions finish
```

`on_exhaustion: finish` lets a live session or stream unit on that limit run on after it dries
(still bounded by `session_max_secs`); a session is cut only when a limit WITHOUT `finish` runs
dry. Admission is unchanged: a new session on a dry budget is refused either way. The only value
is `finish` (omit the key to cut, the default); any other value, `null`, or the key on a
`requests`, `tokens` or `concurrent` limit fails validation, and `on_exhaust: finish` is refused
with a hint naming `on_exhaustion`. 1.5.5 had no `on_exhaustion` key and no session units. The
admin group read (`GET /api/v1/admin/groups/{name}`) returns the key on the limits that set it.

When a live unit first crosses a `finish` limit, the engine records `budget_overshoot`. Later checkpoints add the additional priced usage to `busbar_budget_overshoot_micros_total` for that limit. A low-balance notice exists in the plane interface, but this build exposes no configurable `warn_at_percent` threshold. Use the usage records for balance alerts.

**Auto-provisioned children (`child_default`).** A group may carry a limit template for children
created under it at runtime (e.g. a per-user `user:<sub>` leaf provisioned on first self-mint):

```yaml
groups:
  org:
    child_default: { limits: [ { budget: 500, per: month } ] }   # the org-wide default
  engineering:
    parent: org
    child_default: { limits: [ { budget: 2000, per: month } ] }  # overrides the org's for ITS children
  accounting:
    parent: org                                                  # no template of its own
```

The template's `limits:` use the same shape as any group's `limits:`. Resolution is
**nearest-ancestor-wins**: provisioning walks up from the immediate parent and copies the first
`child_default` it finds: a leaf under `engineering` gets the 2000 budget, one under `accounting`
inherits the org's 500. No template anywhere on the chain means the new child is **inherit-only**:
no limits of its own, capped solely by the parent chain. `child_default` never changes what the
declaring group itself enforces, and pool qualifiers inside a template are validated like any
other limit's.

---

### `pricing`

One pricing table for every plugin kind. A price is `rate(subject, thing)`:

- **subject** is `<kind>/<instance>[/<lane>]`, built by Busbar from what it knows (the instance that
  answered, and for a plane the member it routed to), never from plugin text. Only planes have lanes.
- **thing** is a ledger thing the plugin declares (`D_LEDGER`, `[a-z0-9_.:]{1,64}`, `.` separates a
  qualifier such as `output.priority`), or a sum it declares.
- **rate** is abstract micro-units per ONE unit of the thing, read exactly (the same scale as a plane's
  `rate_card`; a string keeps a fraction exact, `"0.3"`).

Only trailing wildcards are allowed: `<kind>/*` prices every instance of a kind, `plane/<term>/*` every lane
of one plane, `plane/*` every plane. The most specific entry that matches a subject wins as a whole: its
things are never merged with a wildcard's, so each price comes from one line. A thing no matching entry
prices is recorded, never billed (Busbar warns once per subject and thing). A principal with a spend
`budget` is refused `409 unpriced_class` for a member whose usage cannot be priced, never served at
nothing; a spend budget holds a request's expected usage at the price of the member Busbar routes to
(see [`budget`](#groups)).

Every row a plugin states (`{thing, total}`, the request's latest total of the thing in millionths) is
audited as it is stated and posted to the principal of the request it was stated for. The rows an auth
instance states while it verifies a data request's credential are kept for that request and posted with
its usage once it is admitted; rows stated for no admitted request are recorded under the stating
plugin's system identity, never billed to a principal.

```yaml
pricing:
  auth/corp-ldap:            { connections: 1000000 }   # "LDAP: 1 per connection"
  plane/pools/claude-sonnet: { input: 3, output: 15, cache_read: "0.3", cache_write: "3.75" }
  plane/pools/*:             { input: 5, output: 25 }   # any other member of `pools`
  hook/headroom:             { checks: "0.01" }
  export/*:                  { records: 0 }             # explicitly free
```

A plane's own `<term>.rate_card.<lane>.units` stays a permanent alias of `plane/<term>/<lane>`; writing the
same subject both ways is refused. A plane's fees stay `<term>.fees`. Prices set here start a rate era when
the configuration is applied; a signed rate-history amendment of the same subject wins over it.

### `rate_card` and `per_request_fee`

Each plane declares its billable units and records a count per unit; core prices `count x rate_card[plane][unit]` from the card under the plane's root block (`<term>.rate_card`, `<term>.fees.per_request`), see [per-plane rate cards](#per-plane-rate-cards-toolsrate_card-agentsrate_card-streamsrate_card-decisionsrate_card). The model plane's per-model card (`pools.rate_card`, one `units:` map per model) is documented in [models plane configuration](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/configuration.md#rate_card-and-per_request_fee).

<!-- docs-truth: `plugin_rate_cards` is not a configuration key: the config file and `PUT /config/settings` refuse it as an unknown field (`DeployCfg` and `RootSettings` deny unknown fields and have no such member). Plugin measurement rates are set only by a rate-history amendment submitted by an authenticated administrator with full scope for a measurement lane (`POST /ledger/amend-rate-history`), and the stored card keeps what it set. -->

#### Per-plane rate cards (`tools.rate_card`, `agents.rate_card`, `streams.rate_card`, `decisions.rate_card`)

The reserved `rate_card` key is also accepted, core-owned, under every non-models plane's own section —
`tools:`, `agents:`, `streams:`, `decisions:` — one card per plane, resolved independently of the
`pools.rate_card` card and of every other plane's card (there is no root `rate_card:` in 1.6.0). Each entry is the same `{ units: {...} }` shape on every
plane: each unit the plane declares, priced under its own name (`units` is the entry's only key); the field-by-field grammar for each is documented in
[MCP](https://github.com/GetBusbar/busbar-plane-mcp/blob/main/docs/mcp.md) (`tools.rate_card`, keyed by tool name — prices `tool_calls` and `bytes`),
[A2A](https://github.com/GetBusbar/busbar-plane-a2a/blob/main/docs/a2a.md) (`agents.rate_card`, keyed `agent:<id>` — prices `bytes`, the request + response
body bytes an A2A hop relayed both ways), and
[voice.md](https://github.com/GetBusbar/busbar-plane-streaming/blob/main/docs/voice.md) (`streams.rate_card`). The same rule applies to every plane:
its plugin declares the units it measures, and the host checks its configured lanes against
those declarations. A present card must carry an entry for every configured
lane (for example every agent under `agents:`); one silent about a lane fails boot and every apply
with a paste-ready stub. A named lane may leave any unit the plane declares unpriced: that unit is still recorded and can
be limited and budgeted by count, it is billed nothing, and it never refuses the configuration
(write an explicit `0` to say it is free on purpose, or a rate to bill it). A missing
card disables usage-based pricing for that plane (a BUSBAR-3026 warning per lane); recorded
quantities are never discarded. An explicit zero rate makes a unit free. Spend-budget admission
and complete cost calculations still require the relevant rates; nothing treats an unknown cost
as zero. `GET /usage`, `/groups/{name}/usage` and `/keys/{id}/usage` surface that refusal as
`409 unpriced_class` (`{"error":{"code":"unpriced_class","message":"usage cannot be priced: the
rate card in force names no price for class \`<class>\` of \`<lane>\`"}}`) instead of a bare `500
internal`; no figure moves, only the status and code the caller sees change.

> **Upgrading from 1.5.5.** Standalone `busbar-migrate` converts a 1.5.5 `rate_card:` once, into
> `pools.rate_card` entries of `units` at the figures 1.5.5 billed: each 1.5.5 rate becomes the unit
> it priced, an absent or `0` cache-write rate becomes the input rate, the cache-write TTL units
> take that write rate, and every other unit the plane declares is written at `0` (see
> [the 1.6 migration guide](migration-1.6.md#usage-and-rate-cards)). Review the converted card and
> price the units you bill. The declared classes per plane are: `pools` (LLM) = `input`, `output`,
> `cache_read`, `cache_write` and the plane's open classes (40 in 1.6.0: `search_units`,
> `classifications`, `web_fetch_requests`, the Bedrock `guardrail_*` units, the cache-write TTL,
> Responses tool and Interactions tier classes, and others), listed in
> [models plane configuration](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/configuration.md#rate_card-and-per_request_fee); `tools`
> (MCP) = `tool_calls`, `bytes`; `agents` (A2A) = `bytes`; `decisions` = `decision`, `request`, `input_tokens`,
> `output_tokens`; `streams` (voice) = `audio_tokens_in`, `audio_tokens_out`, `text_tokens_in`,
> `text_tokens_out`, `audio_seconds_in`, `tool_calls`, `image_tokens_in`, `video_tokens_in`,
> `session_ms` (the session's duration in whole milliseconds from when its session fee becomes owed: the far end's
> acceptance, or on the Gemini Live door the moment the caller's `setup` is sent to it),
> `unitemized_tokens` (the part of a stated Gemini Live total the itemized counts do not reach;
> a `streams.rate_card` lane that does not price it bills it nothing) and
> `tool_use_prompt_tokens` (Gemini Live's tool-use prompt count; always recorded, and a lane that
> leaves it out bills it nothing). Neither
> of the last two counts toward the `tokens` sum (see
> [the 1.6 migration guide](migration-1.6.md#streams-plane-gemini-live-counts-outside-the-token-classes)).
> (`cached_tokens` is reported by both duplex dialects but is
> a SUBSET of the input token classes above, not a class beside them — pricing it too would
> double-bill the same cached input, so it is not a declared billable class; it is carried,
> unbilled, as attribution only.) A plane with no `rate_card` of its own is unaffected (absent =
> billing off, no refusal).

---

### `store`

The store as a plugin instance: `{ module, settings }`. **Optional, and literal**: a config with no `store:` block has no store. No store image is admitted for it, no store instance opens (`busbar --list-plugins` shows none), and the engine still boots and serves; it says once at boot that nothing is kept past the process and that its deployment id changes at every restart. A feature that keeps records past the process is then refused by name at `--validate` and at boot (BUSBAR-3120), each refusal naming the feature's key and `store:` as the remedy: `keys` in `auth.chain` (keys minted by the admin API), self-minted keys (`auth.policy.self_mint` with a sign-in provider in the chain), a group's `limits` or `child_default`, priced usage (a plane's `rate_card` or `fees`), and the core OAuth issuer (`issuer:`). With no store the admin API still answers reads; a key mint answers 409 and a config mutation answers its locked-overlay refusal, each naming `store:`. A principal transition is refused at boot. `busbar-migrate` inserts `store: {module: memory}` for a 1.5.5 config with no block, which is what 1.5.5 did. There is no default store. `memory` is the one store compiled into the binary (keys, usage, and the audit log reset on restart); every durable backend is a `kind: store` plugin, a signed tarball released and documented on its own.

```yaml
store:
  module: <store-plugin>        # the alias of an admitted `kind: store` plugin
  settings: { }                 # that plugin's own configuration
```

| `module` | Source | `settings` |
|---|---|---|
| `memory` | a plugin, compiled in | none |
| a `kind: store` plugin alias | signed plugin tarball in `plugins.dir` | the plugin's own keys; see the plugin's documentation |

`settings` is the store module's OWN opaque configuration, passed through verbatim. A non-`memory` store requires `plugins.enabled: true` and the store's tarball in `plugins.dir`, or Busbar refuses to boot naming the flag/plugin. Which durable stores exist, what each one's `settings` take, and whether a store is single-node or cluster-shared are the store plugin's own documentation, not core's.

**Atomic commit and the money store:** busbar keeps spend, budgets and its journal in the store, and refuses at `--validate` and at boot (BUSBAR-3180) any store image that does not declare `FB_ATOMIC_COMMIT`. The Valkey store declares it, with written conditions, and is not refused as the money store. Checked at open and refused at boot if unmet: a standalone Valkey 8 or newer primary (never Valkey Cluster), `maxmemory-policy noeviction`, and healthy AOF with `appendfsync always`. Kept by the operator: a single writing server (replication is asynchronous and the store issues no `WAIT`, so a failover can lose acknowledged commits), memory headroom for the largest commit, and nothing else writing the `busbar:v4:` keyspace. The full conditions, and what the store's tests do and do not cover, are in the Valkey store's README (section "Atomic commit: declared, and the conditions it holds under").

**Fleet semantics (honest):** with a cluster-shared store behind N Busbar nodes,
virtual keys, accumulated usage, the audit log, and the revocation denylist are genuinely shared.
Each node admits against credit it reserved from the shared store by an atomic conditional write.
Fleet reservations cannot exceed the configured cap. Tokens and spend settle after the response,
so requests already in flight can take actual token use or spend over its cap (see [operations.md](operations.md)). Over `store: memory` each
node enforces its caps alone.

**Metering retention (all backends):** `usage_metering` rows are one per (key,
metering-bucket day, model, provider), accumulated forever. Busbar has no prune path on any store
backend, because metering is observability only,
never consulted for enforcement. Row
CARDINALITY is bounded by your config (keys × buckets × models × providers), but the TIME dimension
is not, so the table grows without bound unless you retain it yourself. `list_metering(bucket)` reads
exactly one day, so deleting rows for buckets older than N days is safe and cannot affect admission,
billing, or any other enforcement path. It is a plain `DELETE` against your store's own schema, on
your own retention horizon; Busbar does not choose one for you.

**Backend caveats:** transport security for a store's network connection follows the
[plaintext rule](#advancedtls): the connection goes through the host connector, which verifies TLS
against `outbound.tls` and refuses opportunistic or plaintext modes unless the instance carries an
explicit `insecure_transport` acceptance. Retention, TTLs and TLS options beyond that are the store
plugin's own documentation.

---

### `audit`

The `audit:` block tunes the audit notary, the task that signs a stamp over the newest audit line
(`crates/busbar-kernel/src/config/sections.rs:1205-1214`). It is boot-time, and a 1.5.5
configuration does not set it. The block accepts exactly the keys below; any other key refuses the
configuration.

| Key | Type | Default | Values | Meaning |
| --- | --- | --- | --- | --- |
| `seal_every` | integer, milliseconds | `1` | whole number from `1` to `1000`, written with no unit | How often the notary signs a stamp over the newest audit line. One stamp vouches for every line before it. Each stamp carries the interval that signed it (`Stamp.every`, `crates/busbar-kernel-audit/src/stamp.rs:79`). The notary-stall alert fires when no stamp has been written for ten intervals, at least one second (`crates/busbar/src/root/durability/notary.rs:331-333`). `0`, `1001`, a negative number, a string such as `"1ms"` and a fraction are refused. |

```yaml
audit:
  seal_every: 1
```

---

### `providers`

The connection library: one entry per upstream, for every plane. Its keys, its two reference forms, its credentials and its consent keys are documented once, in [The connection library (`providers:`)](#the-connection-library-providers); the keys a deployment entry states are in [Deployment entry](#deployment-entry-providers-in-configyaml).

**Reserved name:** a provider named `admin` (or any name beginning with `admin/`) is a startup error.

---

### `models`

Plane-owned: `models` is a reserved key inside the model plane's `pools:` block (a legacy root `models:` is moved there by the migration). Its fields, the upstream model id and the rest are documented in [models plane configuration](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/configuration.md#models). Core only checks that a `provider` a member names exists in the [provider library](#providers).
---

### `pools`

A pool is a named, weighted group of model lanes with shared failover, breaker, and affinity config. Pools are optional, a deployment can route directly to models without any pools.

**Target a pool** with `POST /smart/v1/messages` (Anthropic ingress), or by setting `"model": "smart"` in `POST /v1/chat/completions` (OpenAI ingress), `POST /v2/chat` (Cohere), etc.

**Reserved name:** a pool named `admin` is a startup error. A pool name must not collide with any provider or model name.

#### Members and weights

```yaml
pools:
  smart:
    members:
      - model: claude-sonnet-4-5
        weight: 8
      - model: gpt-4o
        weight: 2
      - model: gemini-1.5-pro
        weight: 1
```

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `model` | string | **yes** | n/a | Name of a model in `models`. Must be a configured model; a missing model is a startup error. |
| `weight` | integer | no | `1` | Relative selection share under smooth weighted round-robin (SWRR), computed over the currently healthy/usable members. Must be ≥ 1. `0` is a startup error. |
| `context_max` | integer | no | none | This member's maximum context window (tokens), declared to the plane that owns it; core does not exclude members by it (see [context-length failover](#context-length-failover)). |
| `attempt_timeout_ms` | integer | no | none | Accepted on member objects for schema compatibility, but per-member `attempt_timeout_ms` overrides are not currently enforced by the engine. Pre-header waits are bounded by the pool's remaining `failover.timeout_secs` budget and `limits.upstream_request_timeout_secs`. See [Per-attempt timeouts](#per-attempt-timeouts-attempt_timeout_ms). |
| `reasoning` | bool | no | the model's value | Per-pool override of the model-level `reasoning` capability flag (member wins), so the same lane can allow thinking in a research pool and refuse it in a latency-critical one. See [Cross-protocol reasoning](#cross-protocol-reasoning-reasoning). |
| `tier` | string | no | none | Operator-declared routing tier label (e.g. `"primary"`, `"overflow"`, `"large"`, `"small"`). Inert for plain weighted pools (no hooks). Exposed to gate hooks as the `tier` field on each candidate. See [Pool `hooks`](#pool-hooks-ordering-and-gates). |
| `tags` | list<string> | no | `[]` | Free-form string labels (e.g. `["opus", "large-context"]`). The `restrict` gate verb intersects the candidate set against these tags (compliance pinning). Exposed to gate hooks for tag-based candidate selection. Inert for plain weighted pools. |

The member object above is the canonical form and the one the 1.6.0 upgrade preserves as written. A pool whose members carry nothing but a weight may instead list them as bare model names with a pool-level `weights: { <model>: <n> }` map; the two spellings are equivalent, may be mixed, and an inline `weight:` wins over the map for that member. A pool-level `tier:` and `attempt_timeout_ms:` likewise apply to every member that does not state its own. With `weights:` absent and bare names only, the pool is an ordered failover list with the first member as primary.

Selection uses Nginx-style smooth weighted round-robin (SWRR) across the healthy subset. A tripped, dead, or capacity-exhausted member is skipped and its share redistributes to the remaining members automatically. Selection state is isolated per-pool (separate SWRR shard), so unrelated pools that share a lane select independently.

**Empty `members` list is a startup error.**

A pool spanning members that use different underlying protocols produces a startup **warning** (not an error). Cross-protocol requests are translated via the IR (intermediate representation), which carries every field it models into the target's native shape. Source-only fields (e.g. OpenAI `logit_bias`) are dropped before reaching a foreign backend, and so are the few standard ones with no representation on the target at all; the list is in [Fields the target protocol cannot express](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/protocols.md#fields-the-target-protocol-cannot-express), and every drop emits a `warn!` naming the field. Attachments (documents, audio, video) cross. Same-protocol members are unaffected: those requests are forwarded byte-for-byte.

---

#### Per-attempt timeouts (`attempt_timeout_ms`)

`attempt_timeout_ms` is accepted in member configuration for schema compatibility, but per-model and per-member `attempt_timeout_ms` overrides are not currently enforced by `busbar-engine`. Core itself enforces a fixed 10 s connect/TLS handshake timeout, `limits.upstream_request_timeout_secs` after initial send until response headers arrive, and the request's remaining [`failover.timeout_secs`](#failover) budget across credential lookup, dial, send, and response headers.

---

#### Cross-protocol reasoning (`reasoning`)

Plane-owned: the model plane's reasoning/thinking translation and its per-effort budgets are documented in [models plane configuration](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/configuration.md#cross-protocol-reasoning-reasoning).
---

#### Pool `hooks`: ordering and gates

**Hooks are DEFINED once, at the top level, and REFERENCED by bare name.** The top-level
`hooks:` map is the definition surface: `<instance-name>: { module, settings, … }`. Every ATTACH
point (the reserved all-pools `pools.hooks:` list and each pool's own `hooks:` list) carries BARE
NAMES only. Inline hook instances are gone, and so is the removed top-level `global_hooks:` list.
The SAME module may back several named hooks: a different scope or different settings is a new NAME,
and the name is the instance.

A pool's `hooks:` list therefore holds two kinds of bare name:

- a **built-in ordering strategy**: `weighted` \| `cheapest` \| `fastest` \| `least_busy` \| `usage`
  (at most one per pool: it sets the base ranking; the default is `weighted`, the zero-cost SWRR
  baseline);
- a **defined hook name**: a key of the top-level `hooks:` map. Its `module:` names a loaded
  `kind: hook` plugin by signed-manifest name/alias (there are no built-in `socket`/`webhook`
  transports; a hook is always a signed plugin), so it requires `plugins.enabled: true` and the
  tarball installed in `plugins.dir`. An unresolvable `module:`, or a
  reference to a name that no `hooks:` entry defines, is a fail-closed boot error.

```yaml
plugins: { enabled: true, dir: /etc/busbar/plugins }

hooks:                                                 # the DEFINITION map (define once)
  audit:
    module: <hook-plugin>                              # a `kind: hook` plugin alias
    kind: tap
    phase: [request, response]                         # a LIST of stages; omit = all four
    on_error: nothing
  pii:
    module: <hook-plugin>                              # a `kind: hook` plugin
    settings: { }                                      # the plugin's own settings
    kind: gate
    timeout_ms: 5
    prompt: ro
    on_error: reject
  rank:
    module: <hook-plugin>                              # the SAME module, a second named hook
    settings: { }
    kind: gate
    timeout_ms: 5
    on_error: nothing

pools:
  hooks: [audit]                                       # RESERVED: attaches to EVERY pool
  upstream_credentials: own                            # RESERVED: the all-pools default
  smart:
    hooks: [cheapest, pii, rank]                       # base strategy + two gates, BY NAME
    members:
      - model: claude-sonnet-4-5
        weight: 2
        context_max: 200000
        tier: primary
        tags: ["sonnet", "fast"]
      - model: gpt-4o
        weight: 1
        context_max: 128000
        tier: primary
        tags: ["gpt4"]
      - model: gpt-4o-mini
        weight: 1
        tier: overflow
        tags: ["cheap"]
```

**The two reserved keys at the `pools:` level.** `hooks` and `upstream_credentials` are RESERVED: a
pool may not be named either (a startup error). They carry the all-pools default, and they combine
with a pool's own value differently, by TYPE:

| Reserved key | Type | Combine rule |
|---|---|---|
| `pools.hooks` | LIST | **ADDITIVE**: a pool fires `pools.hooks` ∪ its own `hooks:`. Deduped by name: a hook named in BOTH lists fires exactly ONCE, at its first position. |
| `pools.upstream_credentials` | SCALAR (`own` \| `passthrough`) | **OVERRIDE**: a pool's own `upstream_credentials:` replaces the all-pools default outright. `own` (the default) sends the configured provider credential upstream; `passthrough` sends the caller's own provider key, read from the one carrier assembly fixed for the member (see `allow_caller_credential` under `auth.role_bindings`). A credential the auth chain consumed (an identity token, a virtual key) is never sent: configuration that would need it is refused (BUSBAR-3414). This is where the retired `auth.upstream_credentials` went: whose credential reaches the provider is a ROUTING property. |

**Semantics:**

- The `cheapest` strategy derives each member's cost scalar from `pools.rate_card`
  (members carry no cost fields).
- All decision gates (the pool's own and every all-pools attach) fire **concurrently** per request
  and reconcile deterministically: any `reject` wins (the lowest-`priority` gate's status surfaces, and its message when
  the gate sets `expose_message: true`), `restrict`s intersect (an empty intersection applies that gate's `on_empty`,
  fail-closed by default), and with multiple `order`s the last in the chain wins. A restriction
  persists across every failover hop.

**Hook definition fields** (`hooks.<name>`, alongside the module's opaque `settings`; full model in
[Hooks](hooks.md)):

| Field | Type | Default | Description |
|---|---|---|---|
| `module` | string | **required** | The `kind: hook` plugin backing this named instance, by signed-manifest name/alias. The same module may back several named hooks. |
| `settings` | map | `{}` | The plugin's own opaque config, pushed to it via the `configure` wire message. Its keys are the plugin's own documentation; any outbound call it makes goes through the [destination guard](#advanced). |
| `groups` | n/a | n/a | Not implemented in this release: a definition naming `groups` is refused at load instead of firing for every caller. Any other key a definition does not take, and a `phase` word that names no stage, are refused too. |
| `phase` | list<string> | all four stages | The pipeline stages this hook fires at: `request` \| `candidate` \| `routing` \| `response`. A **LIST**. Omitting `phase:` means exactly those four core stages. `output` makes the hook an [output gate](hooks.md#output-gates): a gate whose only phase is `output`; it is never part of the omitted default. |
| `kind` | `tap` \| `gate` | `gate` | `gate` = fire-and-wait (may rank/reject/restrict/rewrite); `tap` = fire-and-forget observation. |
| `output_window_bytes` | integer | `4194304` | Output gates only: how many bytes of a streamed answer are held back and screened at a time (1 to 4194304). Several output gates on one request hold the smallest. Stated on any other hook, it is refused at startup. See [output gates](hooks.md#output-gates). |
| `timeout_ms` | integer | `1` | Hard wall-clock deadline for a gate decision. Raise it when the hook does I/O. On timeout the decision is coerced to `on_error`. An output gate must state its own; at the default it is refused at startup. |
| `on_error` | keyword or ref | `nothing` | `reject` for a `prompt: rw` hook and an output gate (which accepts no other value); otherwise `nothing`. Fallback when a gate times out / errors / saturates: a bare terminal (`nothing` \| `weighted` \| `reject` \| `first`) or a structured hook reference `{ hook: <name> }` (a chain, proven terminating at boot). A gate's deliberate `reject` reply is a decision, not a failure. |
| `on_empty` | string | `reject` | A restrict gate's empty-intersection behavior: `reject` (fail closed, 503) or `weighted` (advisory escape). |
| `prompt` | `no` \| `ro` \| `rw` | `no` | Prompt-content grant: `ro` sends the prompt read-only; `rw` additionally allows a `rewrite` reply. `rw` on a tap is a startup error. |
| `user` | `no` \| `ro` | `no` | Caller-identity grant: governance key id/name (never the secret) + the body's end-user field. |
| `priority` | integer | `0` | Chain ordering key: orders the rewrite transform chain and tie-breaks the reconcile. |
| `signals` | list<string> | `[]` | Typed signals this hook requests from the signal catalog (names are the catalog's; an unknown name fails parse). Omission grants no additional signal. Declaring a signal here is what makes the engine compute and project it. |
| `expose_message` | bool | `false` | Whether this gate's `reject` message reaches the caller. Off, a refusal is stated in Busbar's words only (`the request was refused by policy`, at the gate's status). On, the message is sanitized, capped at 300 characters and appended to that text (`the request was refused by policy: <message>`); a message naming a plugin error code is dropped. |

The per-member `tier` and `tags` fields documented in [Members and weights](#members-and-weights)
feed the ordering strategies and gate candidates. The deciding policy and the answering member
are on the unit record (`GET /api/v1/admin/records`) and in the request log's `route_policy` field;
by default Busbar adds no routing headers. With `advanced.response_headers.route_policy: true`, a request
that reaches routing gets the route ID in `x-busbar-route-policy` and, if a member answered, its name in `x-busbar-route-target`.

---

#### `breaker`

Circuit-breaker tuning for a member set (pool). In the live engine (`crates/busbar-engine/src/pipeline.rs`), breaker runtime state (`LaneStats`: failure streak, cooldown deadline, trip count, and active-probe `unhealthy` flag) is **shared per lane** across every pool and direct route that uses that lane. Each pool supplies its own `breaker:` thresholds (`consecutive_n`, `base_cooldown_secs`, `max_cooldown_secs`) when recording attempt outcomes through that pool; direct routes use the built-in defaults `(3, 15, 120)`.

**This block is accepted on a pool, and only on a pool.** On the models plane that is an entry of the top-level `pools:` map. MCP and A2A failover pools are NOT in the top-level `pools:` map: each plane's pools live under the reserved `pools` sub-key of that plane's own section (`tools.pools.<name>`, `agents.pools.<name>`), and the section a pool is written in is its plane. Such a pool takes `members:` (registration names from the same section; a member from another section, or one the section does not define, fails boot) and member-set settings (`weights`, `tier`, `attempt_timeout_ms`, `failover`, `on_exhausted`, `affinity`, `upstream_credentials`, `member_granted`), with the same `breaker:` keys and defaults as below; its `hooks:` list is refused (BUSBAR-3127). A plane pool written in the top-level `pools:` is read as an LLM pool, so its members are refused as unknown models; `busbar-migrate` moves such pools under their section. A `breaker:` on a registration itself (`tools.<server>.breaker:`, `agents.<agent>.breaker:`) is not accepted: `tools:` and `agents:` entries reject unknown keys, so it fails at boot rather than running with the block ignored. The complete MCP and A2A grammar, with every boot refusal, is in [MCP](https://github.com/GetBusbar/busbar-plane-mcp/blob/main/docs/mcp.md) and [A2A](https://github.com/GetBusbar/busbar-plane-a2a/blob/main/docs/a2a.md). The streaming plane noun, `streams:` (live voice), is a singular section rather than a named-definition registry, so it has no pools and no `breaker:` block of its own; its complete grammar is in [voice.md](https://github.com/GetBusbar/busbar-plane-streaming/blob/main/docs/voice.md). The same is true of the `sampling_bounds` block of a `tools` registration, the per-upstream bounds on a server-initiated `sampling/createMessage` ask (`max_messages`, `max_prompt_bytes`, `max_stop_sequences`, `max_stop_sequence_bytes`, `temperature_min_milli`/`temperature_max_milli`, `max_input_response_bytes`): each defaults to a shipped ceiling and an ask past a bound is refused by name, never relayed; the full grammar is in [MCP](https://github.com/GetBusbar/busbar-plane-mcp/blob/main/docs/mcp.md).

```yaml
tools:
  format: 2
  servers:
    search-eu: { url: "https://eu.example/mcp", pin: { mechanism: unpinned } }
    search-us: { url: "https://us.example/mcp", pin: { mechanism: unpinned } }
  pools:                                   # the tools plane's failover pools
    search:
      members: [search-eu, search-us]      # first = primary
      breaker:
        trip: { mode: consecutive, consecutive_n: 3 }
```

```yaml
pools:
  primary:
    members:
      - model: claude-sonnet-4-5
      - model: gpt-4o
    breaker:
      trip:
        mode: consecutive
        consecutive_n: 3
      base_cooldown_secs: 15
      max_cooldown_secs: 120
```

| Field | Type | Default | Effective behavior | Notes |
|---|---|---|---|---|
| `trip.consecutive_n` | integer | `3` | Floored at `1` if `0` is written | Number of consecutive failures required to trip the lane open (`BREAKER.0 = 3` in `crates/busbar-config/src/planes.rs`). |
| `base_cooldown_secs` | integer | `15` | Floored at `1` if `0` is written | Initial cooldown duration in seconds on the first trip after a healthy period. Subsequent consecutive trips double this duration. |
| `max_cooldown_secs` | integer | `120` | Floored at `1` at runtime | Maximum cooldown duration in seconds (`min(base * 2^trips_since_recovery, max(max_cooldown_secs, 1))`). |
| `trip.mode`, `trip.window_secs`, `trip.threshold`, `trip.min_requests` | legacy | not evaluated | Ignored by the runtime breaker | Sliding-window `error_rate` tripping is not evaluated by `busbar-engine`; the engine always trips on `consecutive_n` consecutive failures. |

**Cooldown details.** When `streak >= consecutive_n` and no cooldown is active, cooldown is deterministic exponential backoff: `min(base_cooldown_secs * 2^trips_since_recovery, max(max_cooldown_secs, 1))` (shift capped at 20). The lane breaker applies no random jitter. When an upstream returns a valid `Retry-After` header (delta-seconds or HTTP-date), Busbar honors it as a per-lane cooldown bounded by `limits.max_honored_retry_after_secs` (default `86400` s) without altering the upstream's wire `Retry-After` header on replayed errors.

**Recovery.** When `cooldown_until_ms` elapses, the lane becomes eligible for selection again. `/healthz`, `/readyz`, and `/stats` reads are side-effect-free. A succeeding attempt or active health probe resets `streak`, `cooldown_until_ms`, and `trips_since_recovery` to `0`; a failing attempt re-arms the cooldown via compare-and-swap at the next doubled duration.

**Disposition by error class:**

| Class | Breaker effect | Lane penalty |
|---|---|---|
| `rate_limit` (gateway credential), `overloaded`, `server_error`, `timeout`, `network`, `3xx` redirect | Transient: increments `err` and `streak`, trips once `streak >= consecutive_n` | Yes |
| `401`, `403` (auth/billing) | Treated neutrally on served responses (`leave_lane_neutral`); no 30-minute sticky hard-down cooldown is armed by `LaneStats` | None |
| `429` / `401` / `403` on caller-owned credential (passthrough), other `4xx` client errors | Caller fault (`callers_fault`), leaves lane neutral | None |
| `context_length` | Context failover: the refusing member is left out of this request and the walk continues | None |

A `context_length` classification is suppressed on any 5xx response, so it cannot mask an upstream outage.

**Omitting the `breaker` block** uses the built-in defaults `(consecutive_n: 3, base_cooldown_secs: 15, max_cooldown_secs: 120)`.

**A plugin instance is configured elsewhere.** Each plugin instance has a breaker cell of its own, tuned under [`plugins.breakers`](#pluginsbreakers), not here.

---

#### `failover`

Bounds how long Busbar will retry across members for a single request.

```yaml
pools:
  resilient:
    members:
      - model: claude-sonnet-4-5
        weight: 3
      - model: gpt-4o
        weight: 2
      - model: gemini-1.5-pro
        weight: 1
    failover:
      timeout_secs: 30
      max_hops: 3
      exclusions:
        - gemini-1.5-pro   # excluded from selection: never picked by the pool, first or as a failover destination
```

| Field | Type | Default | Validation | Notes |
|---|---|---|---|---|
| `timeout_secs` | integer | `120` | Must be `1..=86400` | Wall-clock budget covering credential lookup, dial (separately capped at 10 s), initial send, and response headers (`limits.upstream_request_timeout_secs`) across all hops. Exceeded before request bytes are written -> `503`; exceeded after request bytes were written without a response head -> `504` with breaker penalty and no silent replay (RFC 9110 §9.2.2). (`timeout_secs` is the ONLY spelling; the `deadline_secs` alias is gone and fails boot.) |
| `max_hops` | integer | `3` | n/a | Maximum number of failover hops for one request. A hop is one upstream attempt that fails before the first response byte. (`max_hops` is the ONLY spelling; the `cap` alias is gone and fails boot.) |
| `exclusions` | list<string> | none | Each entry must name a member of **this** pool | Model names that are **never** selected as a failover destination, primary or otherwise. Use to reserve a member for affinity-only use or to permanently exclude a degraded lane. |

**Failover boundary: confirmed non-execution and first upstream byte (RFC 9110 §9.2.2).** Failover runs only when no response byte has reached the client AND non-execution is confirmed: open circuit breaker, pre-write connect/DNS/TLS errors, or explicit pre-execution provider refusals (`429`, `503`, `529`, auth/billing/context-length). Indeterminate post-write transport drops, resets, response-head timeouts (`504`), redirects (`3xx`), and generic `500` server errors stop the walk rather than replaying a potentially executed request. Once streaming has begun (any SSE or event-stream byte sent to the client), an upstream failure cannot fail over; Busbar records the breaker penalty and emits an in-band SSE error event. The client is responsible for retrying at the application level.

**Budget refund.** The lifetime `max_requests` counter is decremented optimistically when a 2xx header is received. If the response body then fails to deliver (transport error after headers), the decrement is reversed, so a partial-body transport failure does not permanently consume a budget slot. A `101` session, and a 2xx answer the caller left part-way, keep the slot: the upstream did the work.

---

#### `on_exhausted`

What to do when every member of the pool is tripped, unhealthy, budget-exhausted, or excluded.

```yaml
pools:
  primary:
    members:
      - model: claude-sonnet-4-5
      - model: gpt-4o
    on_exhausted: { fallback_set: overflow }

  overflow:
    members:
      - model: claude-sonnet-4-5
      - model: gpt-4o-mini
    on_exhausted: reject
```

Supported values in `busbar-config` (`crates/busbar-config/src/planes.rs`) and `busbar-engine` (`crates/busbar-engine/src/exchange.rs`):

| Value | Behavior |
|---|---|
| `reject` | When no saved provider response is replayed, return `503 Service Unavailable` with `Retry-After` set to the soonest active breaker or provider cooldown expiry across the walk's pools (or `1` when none is cooling down); transport failures and `3xx` redirects return `502` (`504` on post-write response-head timeout). When a saving plane retained a provider's retryable error (`429`, `503`, `529`) or indeterminate `500`, replay the provider's status, body, and exact `Retry-After` presence or absence. This is the default when `on_exhausted` is omitted. |
| `{ fallback_set: <name> }` | Route the request to another named pool (upgraded configs using `fallback_pool` or `fallback` are also accepted) and continue the walk under the same hop and wall-clock failover budget. Runtime loop detection stops cycles (up to 5 sets per walk). |

Note: `least_bad` and `{ queue: { max_ms: <ms> } }` are not implemented in the current engine. `busbar-config` only reads `fallback_set` (or `fallback_<noun>` / `fallback`) from `on_exhausted`; writing `least_bad`, `queue`, or another non-fallback value leaves no fallback set configured and falls through to `reject` at runtime.

---

#### `affinity`

Core's pool walk supports deterministic sticky member selection (`order_sticky` in `crates/busbar-engine/src/pipeline.rs`): when a plane emits a non-empty `W_STICKY` key for a walk, Busbar hashes that key (FNV-1a) to pick the starting member and rotates through the remaining members if the starting member is unavailable.

Header-based affinity configuration (`affinity.mode` and `affinity.header_name`, such as `x-session-id`) is **not currently wired** into `busbar-config` or `busbar-engine`. Core does not extract an HTTP header on its own to drive session affinity; sticky ordering runs only when the plane provides `W_STICKY`.

Affinity is a **preference, not a hard pin**. If the hashed starting member is tripped, unhealthy, or budget-exhausted, Busbar rotates to the next usable member in the pool without failing the request.

---

#### Context-length failover

Plane-owned: how a plane declares a member's context ceiling and how an oversized request fails over is documented by that plane; for the model plane see [models plane configuration](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/configuration.md#context-length-failover). Core supplies only the generic failover walk ([failover](failover.md)).
---

### `limits`

Plane-owned: the model plane's operational limits (`default_max_tokens`, `reasoning_effort_budgets`, `request_body_max_bytes`) live inside its own root block and are documented in [models plane configuration](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/configuration.md#limits). Core's own limits are under [`advanced`](#advanced) and [`outbound`](#outbound).

---

### `export`

**`export:` is the single telemetry-egress surface.**
It is a NAMED map (`<instance-name>: { module, settings }`), so the SAME module can back SEVERAL
instances, which the retired type-keyed block could not express at all (two request-log webhooks to
two URLs is a real deployment: app logs plus SIEM). Presence is the switch; an absent/empty block
leaves collection inert.

```yaml
store: { module: memory }
export:
  app-log: { module: request-log-webhook, settings: { url: "https://logs.example.com/busbar" } }
  siem:    { module: request-log-webhook, settings: { url: "https://siem.example.com/busbar" } }
```

Each `module:` names a `kind: export` plugin (an admitted signed plugin, or one linked into the
binary) and `settings:` is that plugin's own opaque configuration, passed through verbatim. Which
modules exist, the streams each carries (metrics, logs, traces), their `settings` keys, defaults
and limits (whether an instance is singleton, whether a route is mounted, delivery bounds, credential
handling) are each plugin's own documentation, not core's. What core owns:

- the named-map shape and `module` / `settings` contract above;
- every outbound connection an export instance makes goes through the [destination guard](#advanced)
  and the [outbound TLS trust store](#advancedtls); a metadata host is always refused;
- the restart and admin-API behavior below.

An instance whose `module:` no installed export plugin answers to (its identity or a former name)
refuses the configuration (BUSBAR-3131), unless the instance carries the explicit, reasoned
acceptance `uninstalled: { accept: skip, reason: "<why>" }`. With it the instance is skipped: it is
not opened, exports nothing, and every boot and apply logs one warning naming the instance, the word
and the reason. `accept` has the one word `skip`; `reason` is required (1 to 256 characters, one
line). Once a plugin answering to the word is installed the instance loads and the acceptance is
inert: remove it then, so a later missing plugin refuses again. The 1.6.0 upgrade writes this
acceptance on each 1.5.5 instance of an exporter 1.5.5 linked in (`prometheus`, `otlp`,
`request-log-webhook`, `request-log-file`), which the default build ships as a separately installed
plugin; see [migration-1.6.md](migration-1.6.md).

Export instance membership, `module`, `streams` and `fields` are **restart-to-apply** for push
delivery: the process keeps its boot-opened sinks and their projections. Removing a definition
therefore does not guarantee that its push delivery has stopped until restart. Settings of an
existing instance of the same module are refreshed live; a refused refresh retains its prior
settings and logs a warning.

The named-map admin API reports boot-bound changes through `reload_to_apply` and `note`, with
`export.<name>` identifying the instance. A pending export deletion returns `200` with those fields;
a fully live deletion returns `204`. Route mounting has its separate restart requirement: a route
absent at boot remains unavailable until restart. Export definitions are not part of the single-value
`PUT /config/settings` overlay.

**Response headers moved.** `Server-Timing: busbar;dur=<ms>` (formerly `observability.emit_server_timing`) is now a `telemetry.response_headers` toggle, default `false` (an old `advanced.response_headers` key is carried there with one warning line). The 1.5.5 `x-busbar-route-policy` / `x-busbar-route-target` headers are kept as the opt-in `telemetry.response_headers.route_policy` toggle, default `false` (the 1.5.5 `advanced.response_headers.route_policy` is carried as written; see [migration-1.6.md](migration-1.6.md)). See [`telemetry.response_headers`](#telemetryresponse_headers) below and [observability.md#response-headers](observability.md#response-headers) for the full catalogue. `busbar-migrate` moves an old `observability.emit_server_timing` key for you; the old key is otherwise an `unknown field` boot error.

---

### Virtual keys and enforcement

The identity/enforcement model in one page. (The config pieces live in the sections above:
[`auth`](#auth) for the chain and role bindings, [`groups`](#groups) for the limit tree,
[`rate_card`](#rate_card-and-per_request_fee) for pricing, [`store`](#store) for durability.)

**A minted key is a busbar-SIGNED, EXPIRING token** `{sub, exp, kid}` (ed25519, signed with
`auth.signing_key`). Verification is stateless: signature + expiry + a small revocation denylist.
Policy (the bound `group`, `allowed_pools`) is resolved from the store by `sub`, so an operator
can rebind or freeze a key without re-issuing the credential. Keys are PURE AUTH: they carry NO
limits; every cap lives on the bound group's chain, and a key with no group is authed +
unlimited (access only).

**Mint** (`POST /api/v1/admin/keys`, guarded by `auth.admin_auth`):

```json
{ "name": "bob-laptop", "group": "bob", "allowed_pools": ["fast"],
  "labels": { "team": "growth" }, "expires_in": "7d" }
```

- `group` must name a configured `groups:` entry (`400` otherwise). Omitted = unlimited key. **Auto-provision**: when `group` names a leaf that does NOT yet exist and `parent` names an existing group, the leaf is created automatically (limits stamped from the nearest-ancestor `child_default`; inherit-only when none), bound to the key, and live in the enforcement chain immediately. If the group already exists, `parent` must match its actual parent (`409` otherwise: a mint never re-homes). Requires `full` scope.
- `allowed_pools` absent or `[]` = NO pools, `["*"]` = ALL pools (an empty list is the
  empty set). The intent is stored exactly as given.
- `expires_in` / `expires_at` are mutually exclusive; the default lifetime is 90 days.
- `"issue": ["sigv4"]` additionally returns `"issued": [{"kind": "sigv4", "public_id", "secret"}]`
  (the access key id and secret access key) for Bedrock-SDK (SigV4) clients, shown once. `issue`
  names at most one kind, and an admitted auth plugin must declare it as its issued kind. (The 1.5.5
  `issue_aws_credential` field is refused as unknown.)
- The signed token is returned ONCE and never stored (the store holds the binding, ledger, and
  denylist, not the token).
- `limits.max_keys_per_principal`: when set to a positive integer, caps how many keys may be
  bound to one group (a group = one principal in the self-service model). An over-cap mint is a
  `409 conflict`. Absent or `0` = unlimited.

**Enforcement** walks the bound group's chain at admission and ANDs every limit (see
[`groups`](#groups) for per-metric semantics). Spend derives at check time from exact ledger
quantities and dated rate history. Forward card changes preserve earlier prices; attributed
backdated corrections apply only to their declared windows. A key bound to a group missing from the
running config fails CLOSED (the rejection names the unconfigured bucket); minting validates the
group exists, and boot re-checks every stored key.

**Admin API routes** (guarded by `auth.admin_auth`, served on `admin_listen`):

| Route | Method | Description |
|---|---|---|
| `/api/v1/admin/keys` | `POST` | Mint a key. Returns the signed token once (`"issue": ["sigv4"]` adds the `issued` SigV4 pair, also shown once). |
| `/api/v1/admin/keys` | `GET` | List key metadata: `{id, name, allowed_pools, group, enabled, created_at, labels}` (never a secret). |
| `/api/v1/admin/keys/{id}` | `PATCH` | `{enabled?, group??}`: freeze/unfreeze the binding, or rebind/unbind the group (three-state: absent = unchanged, `null` = unbind, value = rebind to an existing group). `enabled: true` on a revoked key is refused `409` with `BUSBAR-4044`: revoked is permanent. |
| `/api/v1/admin/keys/{id}/usage` | `GET` | The key's all-time attribution counters (derived spend, tokens, requests) plus chain-derived `rate_headroom`. |
| `/api/v1/admin/keys/{id}` | `DELETE` | Revoke: adds the subject to the durable denylist (enforced immediately, survives restart). Returns 404 if not found. |

See [operations.md](operations.md) for worked payloads and [admin-api.md](admin-api.md) for the
full admin contract (which carries its own version, independent of the binary's SemVer).

---

### `plugins`

The dynamic plugin subsystem: signed plugin tarballs (the seven kinds, store, secret, auth, hook, export, plane and transport, share the same machinery) that Busbar verifies and loads at boot. **Off by default**: with `plugins.enabled: false` (or the whole block absent) no plugin is ever discovered or loaded, and a tarball dropped into the directory is inert. See [plugins.md](plugins.md) for the plugin author guide, the artifact format, and the full trust model.

```yaml
plugins:
  enabled: true                 # MASTER SWITCH, default false. Off = no plugin ever loads.
  dir: plugins                  # where the signed .tar.gz plugin tarballs live (default: plugins)
  trust:
    # busbar's own release key is EMBEDDED in the binary: busbar-signed plugins verify with
    # zero configuration. This block is for THIRD-PARTY publishers and explicit opt-ins.
    publishers:                 # third-party ed25519 signing keys (allowlist)
      - name: acme
        plugins: [acme-store-dynamo]
        keys:
          - { public_key: "<64-hex ed25519 public key>", revoked: false }
    allow_untrusted: false      # default false: unsigned/unknown publisher code is refused
    fips_strict: false          # default false: FIPS allows non-FIPS/unverified plugins with callouts
  min_versions:                 # extra anti-downgrade floors, keyed by manifest name (every
    acme-store-dynamo: "2.0.0"  # trusted publisher also tracks its own accepted high-water mark)
  fetch:                        # tarballs Busbar downloads into `dir` before preflight
    - { release: "org/repo@v1.2.3", sha256: "<64-hex>" }
```

| Field | Type | Required | Default | Notes |
|---|---|---|---|---|
| `enabled` | bool | no | `false` | Master switch. `false`/absent = NO plugin loads (drop-is-inert). A non-`memory` `store.module` with plugins disabled is a boot error naming this flag. |
| `dir` | string | no | `plugins` | Directory holding the signed plugin tarballs (`*.tar.gz`), relative to the working directory. Filenames are irrelevant: identity comes from each tarball's signed manifest. |
| `trust.publishers` | list | no | empty | Entries contain `name`, a nonempty `plugins` list of exact canonical names, and nonempty `keys` records (`public_key`: hex Ed25519, `revoked`: default false). Valid active keys admit only those names automatically. Multiple keys allow rotation overlap; revoked keys refuse. Duplicate identities/keys, weak keys, empty scopes and the reserved `busbar` identity refuse. |
| `trust.allow_untrusted` | bool | no | `false` | Explicit opt-in for unsigned or unknown-publisher code, always labelled unverified. Invalid known-publisher signatures, altered bytes, scope failures, revocations, incompatible ABI and trusted floors remain hard refusals. |
| `trust.fips_strict` | bool | no | `false` | Strict FIPS enforcement toggle (`false` default). When `false` on a FIPS backend, all trust-admitted plugins (`fips_verified`, `known_non_fips`, `unverified`) load with `BUSBAR-6022` warnings in `--validate`/boot, `/api/v1/admin/info`, `/api/v1/admin/plugins`, and `plugin.fips.non_compliant` audit records. When `true`, `known_non_fips` and `unverified` plugins are refused (BUSBAR-6002). |
| `fetch` | list | no | empty | Tarballs Busbar downloads into `dir` before the plugin preflight: at boot (a miss is fatal) and on `POST /plugins/reload` (a miss warns, BUSBAR-6001, and keeps the current artifact). Each entry is exactly one of `{ release: "org/repo@tag", sha256? }` (1.5.5's `github:` key is moved to `release:` by the migrator; downloaded from `https://getbusbar.com/download/<repo>/<tag>/<repo>.tar.gz`; `org` is not part of the URL), `{ url: "https://…/plugin.tar.gz", sha256? }` or `{ env: VAR }` (the variable holds a URL, optionally `url@sha256`); a complete-archive pin is required before dropped native bootstrap/check/migration code executes (see [Plugins](plugins.md#how-plugins-are-secured)); a URL must end in a tarball filename, and an unknown key fails the parse. `sha256` is an integrity pin and the download-skip cache key (a file in `dir` already hashing to it means no network); signature verification remains the trust gate. `--validate` does no network, so it does not fetch. |
| `min_versions` | map | no | empty | Anti-downgrade floors: manifest `name` -> minimum `version`. A floored plugin must prove (trusted signature at/above the floor) that it meets it; no opt-in flag can bypass a floor. First-party plugins are automatically floored at the highest accepted version of each plugin on this host. |
| `breakers` | map | no | empty | Each plugin instance's breaker cell, by instance name: a partial overlay on its kind's defaults. See [`plugins.breakers`](#pluginsbreakers). |

**Fail-closed guarantees:** with plugins enabled, ANY invalid tarball or manifest in `dir` (unparseable, missing/malformed fields, sha256 mismatch, unsupported `abi_version`) aborts boot naming the file and reason; any name/alias conflict between loadable plugins aborts boot naming both. `busbar --validate` checks operator inputs and local artifacts without network access, Store opening or overlay recovery. Authorized native grammar/check callbacks may execute; they require the bootstrap archive authorization described in [Plugins](plugins.md#how-plugins-are-secured). Validation does not prove plugin opening, readiness or backend reachability. `busbar --list-plugins` remains manifest-only.

#### `plugins.breakers`

Each plugin instance (auth, store, secret, hook, export, plane, transport) has one breaker cell of its own: the same cell as an upstream member's, with the same states and single recovery probe (see [Circuit breaker → Plugin instances](circuit-breaker.md#plugin-instances)). This map is the one place to tune it, for every kind, keyed by the instance name: the entry's key under `identity-providers`, `export`, `hooks` or `secrets`, `store` for the store, the plane's section name for a plane, and the image's identity for a transport (one instance per admitted transport image, dropped into the plugin folder or linked into the build alike; a transport has no section of its own). A key that names no instance Busbar opens is refused (BUSBAR-3110) at boot, on every apply and by `--validate`. With no entry an instance takes its kind's defaults:

| Kind | `base_cooldown_secs` | `max_cooldown_secs` | `trip.consecutive_n` |
|---|---|---|---|
| auth, store | `2` (nothing is admitted or billed while one is open, so it retries sooner) | `120` | `3` |
| secret, hook, export, plane, transport | `15` | `120` | `3` |

```yaml
plugins:
  breakers:
    corp:                       # an identity-providers entry (auth)
      max_cooldown_secs: 60     # base 2 s and 3 faults in a row are kept: auth's defaults
    store:
      trip: { consecutive_n: 5 }
```

| Field | Type | Default | Notes |
|---|---|---|---|
| `base_cooldown_secs` | integer | the kind's | The cooldown a trip arms. `>= 1`. |
| `max_cooldown_secs` | integer | `120` | The ceiling the doubling stops at. `>= 1`, `>= base_cooldown_secs` and `<= 3600` (a plugin breaker closes by itself; a longer ceiling is refused, BUSBAR-3110). |
| `trip.consecutive_n` | integer | `3` | Faults in a row that open the cell. `>= 1`. |

An entry is a partial overlay: every field is optional, and a field it omits keeps the instance's **kind** default (an auth entry that writes only `max_cooldown_secs` keeps the 2 s base, not the 15 s an upstream member set defaults to). The merged value is what is validated, so `base_cooldown_secs: 200` alone is refused against the default 120 s ceiling. A plugin cell always trips on faults in a row, because a plugin's healthy call is not counted, so the upstream keys `trip.mode`, `trip.window_secs`, `trip.threshold` and `trip.min_requests` are not taken: they fail the parse, naming the key, as any unknown key does. An entry whose name no section configures is refused, naming the configured instances; that refusal and an out-of-range value are BUSBAR-3110. All of these refuse at boot, on every apply and at `--validate`. The defaults are starting values, to be tuned from the counters.

### `secrets`

Module-level `open()` configuration for `kind: secret` plugins: each entry names its plugin with `module:` (a 1.5.5 module-keyed entry gets `module:` written from its key by the upgrade; an entry without `module` is refused, BUSBAR-3015) and is conventionally keyed by that module name or alias: `secrets.<module>.settings` is delivered to the plugin's `open()` (any secret-reference value in it, such as `token: { env: VAULT_TOKEN }` where an admitted secret module declares the `env` shorthand, is resolved through that module before it crosses the ABI). Absent, every secret plugin opens with `{}`. A secret module linked into the build takes no module-level config and must not appear here. The entry rejects unknown keys. See [plugins.md](plugins.md) for the Vault example.

### `trust`

Core's approvals of plane counterparties: the operator's out-of-band authenticity root and approved
digests of each upstream a plane section configures. Public material only, never a secret reference.
Keyed by the plane's section key (its root term, e.g. `agents`), never by its instance name, then by
the upstream as that section names it:

```yaml
agents:
  format: 2
  agents:
    billing:
      url: https://billing.vendor.example/a2a
      pin: jws_issuer_key                 # the mechanism word; the key lives under trust

trust:
  agents:                                 # the plane section key
    billing:                              # the upstream the section configures
      root: { mechanism: jws_issuer_key, key: "MCowBQYDK2VwAyEA..." }   # Ed25519 SubjectPublicKeyInfo, standard base64
      # fingerprint: <64 lowercase hex>   # optional: an approved document digest
      # items: ...                        # optional: approved item digests (below)
```

Each entry is `{root?: {mechanism, key}, fingerprint?, items?}`; every key is optional and any other
key is refused. `items` maps each item the upstream offers, named as the plane names it (an MCP tool by
the name its server spells it, not its published `<server>_<tool>` name), to the one digest the
operator approved it at, `sha256:` and 64 hex digits. An item with no digest here is not approved and
is refused; an item offered at another digest than the one approved is refused until the operator
approves it again. How the plane computes an item's digest is the plane's documentation. This is the
only place an MCP tool is approved:

```yaml
tools:
  format: 2
  servers:
    acme:
      url: https://tools.acme.example/mcp
      tls: { pin_spki: ["sha256:<64 lowercase hex>"] }
      pin: { mechanism: cert_spki }
      tools_allow:
        search_code: { description: Search the code index. }   # allowed; approved under trust
        send_email: {}                                         # allowed, never approved: refused

trust:
  tools:                                  # the tools plane's section key
    acme:                                 # the server the section configures
      items:
        search_code: "sha256:<64 lowercase hex>"
```

A registration's `schema_hash` approves nothing: an item is approved only here.

A key that is not an admitted plane's
section key is refused (the refusal names `trust.<section key>` when you wrote the instance name), and
so is an upstream the section does not configure. `items` needs an authenticity root: the entry's own
`root`, or a key pin (`tls.pin_spki`), operator CA (`tls.trust`) or program pin (`command.pin`) on the
upstream. An unpinned upstream approves nothing, so `items` written for one is refused at `--validate`
and at boot, naming `trust.<section key>.<upstream>.items`. A 1.5.5 configuration that carried an inline
`pin: {mechanism, key}` is moved here by the upgrade, and so is a stamped configuration whose
section still carries it (no `format`): that boot serves with the key approved here and writes the
section back in the documented form (an approval you already hold for that upstream with another
key refuses the boot, never overwritten). A current configuration states the pin mechanism in the
section and the key here. The plane reads the approval through core's trust book
at admit; core alone approves (see the plane's own documentation for its approval route).

### `security`

Optional. Extends the hardcoded cloud-metadata SSRF denylist. When absent, only the built-in denylist applies. Cloud metadata is refused for every outbound connection, in every egress class, and no configuration admits it. See [Security: Provider upstreams & SSRF](https://getbusbar.com/docs/security/) for the full threat model, the complete denylist, and worked examples.

```yaml
security:
  blocked_metadata_hosts:
    - "169.254.100.1"
```

| Field | Type | Default | Notes |
|---|---|---|---|
| `blocked_metadata_hosts` | list<string> | `[]` | Additional hosts/IPs appended to the hardcoded denylist. Entries may be IP literals or DNS hostnames. Matched with the same obfuscation-aware canonicalization as the built-in list. |
| `allow_metadata_hosts` | list<string> | — | **Retired in 1.6.0 and refused** (BUSBAR-3136). `busbar-migrate` removes it, naming each removed entry (BUSBAR-3411). |
| `allow_all_metadata` | bool | — | **Retired in 1.6.0 and refused** when `true` (BUSBAR-3136). `busbar-migrate` removes it. |

Cloud credentials come from workload identity (IRSA on EKS, workload identity on AKS and GKE) read from a projected token file, never the instance metadata endpoint.

---

## Reserved names

Inside a plane section (`pools:`, `tools:`, `agents:`, `streams:`, `decisions:` and any other section
that registers named entries), a few words belong to Busbar, not to you. A registration named with one
of them is refused at startup with this message, which names the offending word:

```text
[error] BUSBAR-3101: config.yaml: invalid YAML: pools.hooks: a pool may not be named `hooks` (reserved in `pools:`). See https://getbusbar.com/docs/1.6/errors/BUSBAR-3101
```

Rename the registration; any other name works.

### Reserved at the top of every plane section

| Name | What it is for |
|---|---|
| `hooks` | The all-section hook attach list: hooks listed here run for every registration in the section, in addition to each registration's own `hooks:`. Never part of the plane's settings. |
| `upstream_credentials` | The all-section default credential mode (`own` or `passthrough`) for upstream calls; a registration may override it. Core applies it to the members its provider catalog serves (the `pools:` block's models); on a plane section with no such members, any mode but `own` is refused, because nothing would honour it. Never part of the plane's settings. |
| `usage_observations` | Reserved, not supported in 1.6.0: a section that sets it is refused at load (BUSBAR-3171) and by `--validate`, because a setting that is accepted and does nothing is a lie. Remove the key; usage is recorded by the ordinary metering path. The name stays reserved so it is never mistaken for a member set. |
| `routes` | Core's per-route settings, by route id: `routes.<id>.auth_instances` binds a route to the auth instances that judge it (see [Binding a route to its auth instances](#binding-a-route-to-its-auth-instances-planeroutesidauth_instances)); `routes.<id>.media.listen` is the address its media sessions bind on (see [A route's media listener](#a-routes-media-listener-planeroutesidmedialisten)). Never part of the plane's settings. |
| `insecure_transport` | The block's audited plaintext acceptance (`{ accept: plaintext, reason: "..." }`, BUSBAR-3160): core's, read by core before the plane sees the block, never part of the plane's settings. |

### Reserved settings Busbar owns

These words configure behavior of the section or of its pools. A registration is refused when it takes one
of these names and its body is shaped like a registration instead of the setting.

A plane's member-set key is reserved in that plane's block because the plane declares where its member
sets sit (for example `pools:` under `tools:`); it is read and walked by Busbar and never handed to the plane.
A plane that declares its member sets at the top of its block (the `pools:` block itself) reserves no key
for them. A plane that declares no member-set path has no member sets.

| Name | What it is for |
|---|---|
| `breaker` | A pool's circuit-breaker ladder (`base_cooldown_secs`, `max_cooldown_secs`, `trip`). See [`breaker`](#breaker). |
| `on_exhausted` | What a pool does when every member is unavailable (`fallback_set`, `queue`, or `reject`). See [`on_exhausted`](#on_exhausted). |
| `affinity` | A pool's session affinity (`mode`, `header_name`). See [`affinity`](#affinity). |
| `gates` | The ordered list of gating hooks on a pool. See [Pool `hooks`](#pool-hooks-ordering-and-gates). |
| `tier` | A pool member's tier, written in a member object (`{name, tier}`). |
| `work` | Bounds on asynchronous work handles: `max_live` and `retain_s`. Busbar's, never part of the plane's settings. `max_live` is fleet-wide for runs: each node counts its own live runs plus the other nodes' live runs its last money tick read, so the fleet can exceed it by at most the runs the other nodes open within one tick interval (`advanced.usage_flush_interval_ms`); a node that has just started writes no run before its first tick has counted the other nodes' runs and its own earlier ones, and refuses a create that count finds past the bound. A run is closed with its usage unread 10 minutes after its ceiling (the opening time plus the lifetime its plane stated), never at it; a final read after that close bills nothing and is counted and logged (BUSBAR-8035) with its bill for a correction. |
| `timeout` | A registration's wall-clock bound on one attempt to reach it. |
| `rate_card` | The plane's rate card, one lane per entry. See [Per-plane rate cards](#per-plane-rate-cards-toolsrate_card-agentsrate_card-streamsrate_card-decisionsrate_card). |
| `fees` | The plane's `per_request` and `per_session` fees. |
| `expected_units` | The operator's expectation per request of each ledger thing the plane declares (`{<thing>: <count>}`, each a finite number at or above zero): what Busbar shows a hook as a cost term's expected units and holds before the call: as a count on a budget of a unit, and priced at the member Busbar routes to on a spend `budget` (see [`limits`](#groups)). A thing with none is left out of cost recipes and its budget is settle-only. Busbar's, never part of the plane's settings; a thing the plane does not ledger is refused when the plane opens. |

---

## Minimal working example

This example enables anonymous access. A model plane needs its `providers` and `pools.models`. Only features that keep durable records, such as minted keys, require a `store`.

**`config.yaml`:**

<!-- doc-check: config -->
```yaml
config_version: 1
listen: "127.0.0.1:8080"          # loopback: serves this host in the clear, with one boot warning

auth:
  chain: [anonymous]              # an explicit open relay (development only)
  role_bindings:
    anonymous:
      "*": { allowed_pools: [claude] }

providers:
  anthropic:
    api_key: { env: ANTHROPIC_KEY }

pools:
  models:
    claude:
      provider: anthropic
      upstream_model: claude-sonnet-4-6   # the provider's model ID; it defaults to the model name
      max_concurrent: 10
```

**Required environment variable:** `ANTHROPIC_KEY` must be set.

**Routes available:**
- `POST /claude/v1/messages`: Anthropic ingress, directly to the `claude` model.
- `GET /healthz`, readiness check.

The admin listener serves `GET /metrics` under admin authentication. Without a Prometheus [`export`](#export) instance, core renders the application metric families.

`listen` defaults to `0.0.0.0:8080`, which needs `tls:` or a `listen_insecure_transport` acceptance (see [Listeners without TLS](#listeners-without-tls)). Callers present no credential and reach only the `claude` model. No pools.

---

## Full annotated example

This example requires: `ADMIN_TOKEN_SHA256` (the SHA-256 of your admin token, 64 lower-case hex), `ANTHROPIC_KEY`, `OPENAI_KEY`, `GEMINI_KEY`, a signing key at `/run/secrets/busbar-signing.key` (`busbar --generate-signing-key`), and a signed `kind: store` plugin tarball in `/etc/busbar/plugins`.

```yaml
config_version: 1
listen: "0.0.0.0:8080"
listen_insecure_transport: { accept: [plaintext], reason: "TLS terminates at the load balancer" }
admin_listen: "127.0.0.1:8081"      # the admin API always runs on its own listener (loopback: no acceptance)

# ---------------------------------------------------------------------------
# Auth: data-plane callers present minted signed keys (the built-in `keys`
# verifier); the admin API is gated by the operator credential provider.
# ---------------------------------------------------------------------------
identity-providers:
  admin-tokens: { module: admin-tokens, settings: { sha256: "${ADMIN_TOKEN_SHA256}" } }

auth:
  signing_key: { file: /run/secrets/busbar-signing.key }  # REQUIRED with `keys`; no auto-gen
  #                                                        # (`busbar --generate-signing-key`)
  chain:
    - keys
  admin_auth: [admin-tokens]              # a bare PROVIDER NAME (defined above)

# ---------------------------------------------------------------------------
# Groups: the ONE limit tree. Keys bind to a group at mint; enforcement walks
# the chain and ANDs every limit.
# ---------------------------------------------------------------------------
groups:
  growth:
    limits:
      - { requests: 600, per: minute }
      - { budget: 2000000, per: month }
      - { concurrent: 64 }

# ---------------------------------------------------------------------------
# Store: keys/usage/audit/denylist (a plugin; required by features that keep durable records, no default; `module: memory`
# is the ephemeral RAM store, and `busbar-migrate` inserts it for a 1.5.5 config).
# ---------------------------------------------------------------------------
store:
  module: <store-plugin>            # the alias of an admitted `kind: store` plugin
  settings: { }                     # that plugin's own settings

# A non-`memory` store is a signed plugin: the plugin subsystem must be on and
# its tarball installed in `plugins.dir`.
plugins:
  enabled: true
  dir: /etc/busbar/plugins

# ---------------------------------------------------------------------------
# Providers: secret references name where each credential lives.
# ---------------------------------------------------------------------------
providers:
  anthropic:
    api_key: { env: ANTHROPIC_KEY }
    health:
      mode: dead           # re-probe only tripped lanes, every 30s
      interval_secs: 30
      timeout_secs: 5

  openai:
    api_key: { env: OPENAI_KEY }

  gemini:
    api_key: { env: GEMINI_KEY }

# ---------------------------------------------------------------------------
# The model plane's section: its models (one lane each, with its own
# semaphore and breaker), its rate card and fees, and its named pools.
# ---------------------------------------------------------------------------
pools:
  models:
    claude-sonnet:
      provider: anthropic
      max_concurrent: 20
      max_requests: -1          # unlimited lifetime budget
      default_max_tokens: 4096  # injected on cross-protocol hops to Anthropic only
    gpt-4o:
      provider: openai
      max_concurrent: 20
    gemini-1.5-pro:
      provider: gemini
      upstream_model: gemini-2.5-pro      # the alias keeps its 1.5 name; the provider retired gemini-1.5-pro
      max_concurrent: 15
    gpt-4o-mini:
      provider: openai
      max_concurrent: 30        # high capacity overflow lane

  # Pricing: the ONE cost source (abstract micro-units per unit, per model). Every unit
  # the plane ledgers is priced under `units:` by its name (a decimal as a string; 0 = free);
  # a unit an entry leaves out is unpriced. Full unit list (`...` below): models plane
  # configuration, or the stub `--validate` prints.
  rate_card:
    claude-sonnet:  { units: { input: 3, output: 15, cache_read: "0.3", cache_write: "3.75",
                              search_units: 0, web_fetch_requests: 0, unitemized_tokens: 0, ... } }
    gpt-4o:         { units: { input: "2.5", output: 10, cache_read: 0, cache_write: "2.5", ... } }
    gpt-4o-mini:    { units: { input: "0.15", output: "0.6", cache_read: 0, cache_write: "0.15", ... } }
    gemini-1.5-pro: { units: { input: "1.25", output: 5, cache_read: 0, cache_write: "1.25", ... } }
  fees: { per_request: 1 }
  # Primary pool, weighted SWRR with session affinity and a tight breaker.
  smart:
    members:
      - model: claude-sonnet
        weight: 2
        context_max: 200000
      - model: gpt-4o
        weight: 2
        context_max: 128000
      - model: gemini-1.5-pro
        weight: 1
        context_max: 1000000

    affinity:
      mode: session
      header_name: x-session-id

    breaker:
      trip:
        mode: consecutive     # trip fast on a short streak
        consecutive_n: 2
      base_cooldown_secs: 5
      max_cooldown_secs: 60

    failover:
      timeout_secs: 30        # total wall-clock budget across all hops
      max_hops: 3             # at most 3 failover attempts

    on_exhausted: { fallback_set: overflow }

  # Overflow pool, used when every smart member is tripped.
  overflow:
    members:
      - model: claude-sonnet
        weight: 3
      - model: gpt-4o-mini
        weight: 1
    on_exhausted: least_bad   # serve degraded rather than hard 503

  # Cost-optimized pool: the cheapest strategy derives each member's cost
  # from the rate_card above (members carry no cost fields).
  batch:
    hooks: [cheapest]
    members:
      - model: gpt-4o-mini
        weight: 1
        tags: ["cheap"]
      - model: claude-sonnet
        weight: 1
    failover:
      timeout_secs: 120
      max_hops: 3
    on_exhausted: reject

# ---------------------------------------------------------------------------
# Export: the single telemetry-egress surface. Metrics, traces and per-request
# logging are all NAMED instances here (there is no `observability:` or
# top-level `metrics:` block). Each instance names a `kind: export` plugin and
# gives it that plugin's own settings. Omit the block and collection is inert.
# ---------------------------------------------------------------------------
export:
  metrics: { module: prometheus, settings: {} }  # requires the Prometheus export plugin

# ---------------------------------------------------------------------------
# Response headers: the fingerprinting ones are opt-in, default OFF; the security
# ones (HSTS over TLS, nosniff) are on by default (see
# observability.md#response-headers). This example opts into Server-Timing.
# ---------------------------------------------------------------------------
telemetry:
  response_headers:
    server_timing: true
```

Then mint a key for each caller (shown once; bind it to a group and grant its pools):

```bash
curl -s -X POST http://127.0.0.1:8081/api/v1/admin/keys \
  -H "authorization: Bearer $ADMIN_TOKEN" -H 'content-type: application/json' \
  -d '{"name":"team-growth","group":"growth","allowed_pools":["smart"],"expires_in":"30d"}'
```

---

## Startup validation summary

Busbar validates the merged config before accepting any traffic. Fatal errors abort startup; warnings are logged and startup continues.

**Errors (fatal):**

| Rule | Condition |
|---|---|
| Provider name reserved | Any provider named `admin` or beginning with `admin/` |
| Protocol unknown | `protocol` is a word no loaded plane declares (BUSBAR-3126) |
| `base_url` SSRF | `base_url` resolves to a cloud-metadata/IMDS host (e.g. `169.254.169.254`, `metadata.google.internal`) or uses an alternate IP encoding (decimal-int, hex, octal, IPv4-mapped IPv6) that decodes to a metadata address |
| `base_url` plaintext | `base_url` uses `http://` with a public (non-private, non-loopback) host: plain HTTP to a public host would expose the API key on the wire |
| `error_map` value unknown | A value in `error_map` is not one of the nine canonical disposition classes |
| `auth` value unknown | `auth` names a style no admitted `kind: auth` plugin implements (and is not a `module:` instance name) |
| `affinity.mode` value unknown | `affinity.mode` not `session` (the only supported value) |
| 1.x config detected | A 1.x structural marker is present (a `governance:` block, `auth.group_map:`, `auth.mode:`, a top-level `hooks:` **REGISTRY** block (one with `socket:`/`webhook:` entries, or any entry lacking `module:`; the 1.5.3 `hooks:` DEFINITION map is valid and passes straight through), `api_key_env`, `target:` in a pool member): for an unstamped config with one of these markers, follow the [upgrade to 1.5.5](migration-1.6.md#older-releases-to-155) and run 1.5.5 once before starting 1.6.0, and a stamped config holding one is refused by the strict parse (`unknown field`) |
| Retired key present | A retired grammar key is present (`global_hooks:`, `observability:`, a top-level `metrics:` block, `admin_insecure:`, `auth.upstream_credentials:`, `auth.methods:`, `otlp_url`/`otlp_endpoint`): first upgrade an unstamped config with a retired marker to 1.5.5 as described above; a stamped config holding one is refused by the strict parse (`unknown field`) |
| Provider `api_key` unresolvable | A provider's `api_key` reference does not resolve (unset variable, missing or empty file, unknown module, secret-plugin error). `BUSBAR-8020` names the provider and the reference (`env:VAR`, `file:/path`), never the value. Declare `api_key: none` for an upstream that takes no credential |
| `api_key: none` where a credential is required | `none` on any secret other than a provider `api_key`, or on a provider using `auth: jwt-bearer` / `auth: oauth-client-credentials` (both mint their token FROM the credential) |
| `path` malformed | `path` does not begin with `/` |
| Model name reserved | Model named `admin` |
| `provider` reference missing | `models.<name>.provider` does not name a configured provider |
| Unknown top-level key | Any unrecognized top-level key in `config.yaml` (typo fail-closed; every nested block already rejects unknown keys) |
| Plugin store without plugins | `store.module` names a plugin (anything but `memory`) while `plugins.enabled` is `false`/absent; the error names the flag |
| Invalid plugin artifact | With plugins enabled: any tarball in `plugins.dir` that fails structural validation (unreadable/hostile archive, malformed or incomplete manifest, `sha256` mismatch, unsupported `abi_version`); the error names the file and reason |
| Plugin conflict | Two loadable plugins share a `name` or `alias`, or an alias collides with another plugin's name; the error names both |
| Plugin store unresolved | `store.module` does not resolve to a loadable `kind: store` plugin (missing, skipped by trust with the reason attached, or the wrong kind) |
| `max_concurrent: 0` | A concurrency semaphore of 0 never grants a permit (omit the field for unbounded; `0` is the only rejected value) |
| `max_requests: 0` | Zero lifetime budget = permanently unusable lane |
| `default_max_tokens: 0` | Would be injected upstream and rejected |
| Pool name reserved | Pool named `admin` |
| Pool name collision | Pool name matches a provider or model name |
| Empty `members` | A pool with no members is un-routable |
| `weight: 0` | Pool member weight of 0 is invalid |
| `model` reference missing | A pool member's `model` does not name a configured model |
| `failover.timeout_secs: 0` | Zero failover deadline |
| `failover.timeout_secs` too large | Greater than the maximum of `86400` s (24 h); a per-request failover budget over a day is a fat-finger typo |
| `failover.exclusions` dangling | An exclusion names a model not in the pool |
| Fallback pool cycle | `on_exhausted: fallback_set:<X>` where following the chain creates a cycle |
| Fallback pool self-reference | `on_exhausted: fallback_set:<self>` |
| Fallback pool unknown | `on_exhausted: fallback_set:<name>` where `name` is not a configured pool |
| `on_exhausted` malformed | Not `reject`, `least_bad`, `{ fallback_set: <pool> }`, or `{ queue: { max_ms: <ms> } }` (or a mapping naming both `fallback_set` and `queue`) |
| `on_exhausted.queue.max_ms: 0` | A `0` wait never queues (it is just `reject` with extra machinery) |
| `on_exhausted.queue.max_ms` too large | Greater than the resolved failover budget (`failover.timeout_secs × 1000` ms); a queue longer than the whole budget never reaches its ceiling |
| `affinity.mode` unknown | Any value other than `session` |
| Pool `hooks:` names more than one ordering strategy | A pool has one base ordering |
| Pool `hooks:` name undefined | A bare name in `pools.hooks:` or a pool's `hooks:` that is neither a built-in strategy (`weighted`/`cheapest`/`fastest`/`least_busy`/`usage`) nor a key of the top-level `hooks:` map |
| Unknown hook module | A `hooks.<name>.module` does not resolve to a loaded `kind: hook` plugin (by manifest name/alias) |
| Hook plugin subsystem disabled | A `hooks.<name>.module` names a plugin while `plugins.enabled` is false, or the tarball is not installed in `plugins.dir` |
| Hook outbound destination refused | A hook plugin's outbound call to a destination the [destination guard](#advanced) refuses (a metadata host always; request-derived private addresses) |
| `prompt: rw` on a `kind: tap` hook | A tap observes; it can never rewrite |
| Groups tree faults | A `parent` that does not exist (paste-ready stub) or a cycle (the path is printed); any acyclic depth is accepted |
| Malformed group limit | A limit without exactly one metric key, a windowed metric without `per:`, or `concurrent` with a `per:` |
| Breaker `max_cooldown < base_cooldown` | Cooldown ceiling below the base |
| Rate card incomplete | rate_card (or a plane's rate_card) present but missing an entry for a configured model or lane (a paste-ready zeroed stub of the missing entries is printed) |
| Rate card names an unknown model or class | A `rate_card` key that is not a configured model, or a `units:` key the plane does not declare |
| No `auth:` block, or `auth.chain: []` | Refused: an open relay is written as `auth: { chain: [anonymous] }` |
| `auth.chain` names an unknown provider | Every chain entry must be a built-in (`keys`, `anonymous`) or an `identity-providers:` name backed by a loaded `kind: auth` plugin |
| `role_bindings` faults | A binding under a module not in any chain, or a bound `group` that does not exist in `groups:` |
| Operator `token:` | A 1.5 `token:` on an `identity-providers:` definition: the operator credential is `settings: { sha256: ... }` |
| Exposed admin without mTLS | A non-loopback `admin_listen` without `admin_tls.client_ca`, unless `admin_require_mtls: false` is set deliberately |
| `${VAR}` unset in config | Unresolvable interpolation reference |
| `${}` or unclosed `${` | Malformed interpolation syntax |

**Warnings (non-fatal):**

| Condition |
|---|
| `chain` admits `anonymous` and `role_bindings.anonymous` names no group: an open relay with no rate, concurrency or budget limit |
| `pools.upstream_credentials: passthrough` (or a pool override) with a provider whose credential reference resolves non-empty (credential-leak risk) |
| `upstream_credentials: passthrough` on a member while `auth.chain` names an identity-verifying provider (anything but `keys` or `anonymous`): the caller's identity token will be sent to that upstream |
| Heterogeneous pool (members span more than one backend protocol, cross-protocol translation applies) |
| `allowed_pools` on a virtual key (admin API) names a pool not currently configured |
| The ephemeral `memory` store with minted keys: keys, usage, and the revocation denylist reset on restart (choose a durable `store.module` for persistence) |

---

### Login attempt limits

The admin API limits refused admin credentials by source; a source busbar cannot tell (BUSBAR-4036)
is not counted. Tune it with
`auth.login_limits.admin.max_failures` and `auth.login_limits.admin.window` (1m..=24h).

The other `auth.login_limits` settings apply to hosted sign-in at `/auth/token`: the credential
form a credential plugin serves (LDAP's) and, through
`per_source.max_submissions_per_minute`, redirect starts. They do not apply to bearer-token exchange.
`per_account` and `per_source` take `max_failures` and `window` (1m..=24h),
`per_source` also `max_submissions_per_minute`, and `global` takes `max_failures_per_minute`;
`per_source.enabled: false` and `global.enabled: false` turn those two off (logged at every boot).
Redirect sign-in starts (GitHub, OIDC) and credential form submissions draw from the same
per-source budget, `per_source.max_submissions_per_minute`: each start calls the login plugin, so
once one source has spent that many of either kind in a minute, the next of either kind is
answered 429 with `Retry-After` before the plugin is called. Each redirect callback (the return
from the identity provider, a replayed or mismatched one included) spends that budget too, and
hosted sign-in audit rows go through the login audit gate: a minute holds one failure row per
method, reason and source (one success row per method and subject), and one node writes at most
60 failure and throttle rows a minute. Success rows, the node ceilings' refusal rows (under
`source:node`, one a minute each) and the global alarm row are never held back by that budget,
and a per-account throttle row is written once per account and window, spending no count shared with
other accounts (so no number of made-up usernames hides a real lockout); a flood of anonymous
failures hides neither a node-wide refusal nor an account lockout. The gate's latch table is
bounded (65,536 subjects): when it is full of live latches a new failing subject is counted under
its action's one subject-less latch, a node row still latches and an account or success row is
written unlatched; a throttle's first refusal is
logged at warn whether or not its row fits. The rest are counted in one
`auth.login_throttled.suppressed` row: every row the gate held back, of any kind, so the count
includes success rows (a second success for one subject inside its latch's window) and the repeats of the
node ceilings', the global alarm's and the account throttle rows, not only failure and throttle
rows over the budget. It is written once the minute has passed, whether or not another
sign-in follows (by the node's audit sweep, within a minute), and at
an orderly stop before the last audit drain, so a count held at exit is not lost.
On top of that, one node starts at most 20 x `per_source.max_submissions_per_minute` (600 by
default) redirect sign-ins a minute, whatever their sources and even with `per_source.enabled:
false`; the next start is answered 429 the same way. Redirect callbacks have a node ceiling of
their own at the same cap, counted apart from the starts (a flood of starts never refuses a
callback) and also held with `per_source.enabled: false`: the next callback is answered 429 before
its single-use claim reaches the core store (BUSBAR-4071, audited under `source:node`). With
`per_source.enabled: false` that ceiling is the only bound, so one replayed login cookie can spend
it for every honest sign-in on the node: the per-source limiter is the remedy.
Credential sign-in starts and credential form submissions each have a node ceiling of their own at
the same cap, counted apart from the redirect starts and callbacks and from each other, and also
held with `per_source.enabled: false`: the next start is answered 429 before its form is served
(BUSBAR-4070, `limiter=credential_begin_ceiling`), the next submission before its state is
checked, its single-use claim reaches the core store, the per-account limiter or the plugin
(BUSBAR-4071, `limiter=credential_submit_ceiling`); each ceiling's first refusal of a minute is
audited under `source:node`, outside the audit budgets, like the other node ceilings' rows. A
credential start spends the per-source budget like a redirect start, and a submission, like a
callback, is charged to its source's per-source budget before the node ceiling is spent, so one
source (one replayed login cookie) never spends the node's ceiling while the per-source limiter
is on. A caller who knows a username can keep that account's hosted sign-in refused: three wrong
passwords in 15 minutes (`per_account`, by design, fleet-wide) answer 429 for that account from
any source (BUSBAR-4045, warned once a window). The operator's remedy is to raise
`browser_login.max_failures` or shorten `failure_window` for the provider within the directory's
own lockout threshold, and to block the caller's sources upstream; the account's own owner signs
in once the window passes.
A provider's `browser_login.max_failures` / `failure_window` override `per_account` for that
provider. An out-of-range value is refused (BUSBAR-3133).

| Limiter | Default |
|---|---|
| Per account, across every credential method | 3 failures per 15 minutes |
| Per source | 20 failures per 15 minutes, and 30 submissions per minute |
| Global | 600 failures per minute (an alarm that tightens per-source limits, never a refusal) |
| Admin API, refused admin credentials per source | 50 failures per 5 minutes |

- **Per account.** The account is the plugin's first declared text field, normalised (Unicode
  NFKC_Casefold, whitespace collapsed, one `DOMAIN\` prefix and one `@suffix` stripped), keyed by an
  HMAC derived from `auth.signing_key` and counted in the core store, so the budget is fleet-wide.
  Without a signing key, or while the store is unreachable, credential sign-in answers 503 without
  calling the plugin (BUSBAR-4039, BUSBAR-4035). Two names the normaliser cannot fold (a
  sAMAccountName and a UPN with a different prefix) are two budgets; `CORP\alice` and `EMEA\alice`
  share one (only stricter).
- **Per source.** An IPv4 address, or an IPv6 /64 with /48 (100) and /32 (500) aggregates. See
  `client_address.trusted_proxies`. Unknown sources share one per-source budget for their
  redirect starts, callbacks and credential form submissions (a submission there reserves no
  failure). While the node's source table (65,536
  buckets) is full of live sources, a new source shares that one budget too.
- **Answer.** 429 "Too many sign-in attempts" with `Retry-After` = the method's window in whole
  minutes (60..=900), identical whichever limiter tripped and whether the account exists. A wrong
  password stays 401. A method whose provider answered five outages in a minute is held 30 s (503).
- **Plugins** may add the reply extension `reject_hint: account_locked` (or `throttled`) to a
  declined credential; busbar then stops forwarding for that account for its window.
- Rotating `auth.signing_key` resets every account's count (a rolling rotation briefly doubles it).

### `advanced`

The durability tuning, normally omitted:

```yaml
advanced:
  usage_flush_interval_ms: 100      # write-behind flush cadence for in-memory usage/budget counters
  wait_for_commit: false            # arriving with the audit change: answer before or after the records commit
```

Nothing else is chosen here. The other keys older configurations wrote under
`advanced` either stopped being settings (the engine does the one right thing) or moved to the
section they belong to. An old configuration that still carries one loads and applies: a removed
key is ignored, a moved key's value is carried to its new home (unless the new home is also
written; it wins), the old key is never written back, and one warning line per key says so at boot
and on every apply. The [advanced settings reference](#advanced-settings-reference) below lists them.

### `client_address`

Who may state a client's address for it.

```yaml
client_address:
  trusted_proxies: [10.0.0.0/8, 192.0.2.10]   # ingresses/load balancers whose forwarded client address is believed
  header: x-forwarded-for                     # x-forwarded-for (default) or forwarded
```

`trusted_proxies` decides **who sent a request** for the login attempt limiter and the admin door.
The forwarding header is read only when the socket peer is inside `trusted_proxies`, right to left
past trusted hops; an unreadable hop makes the client unknown, never the proxy. A private or
loopback peer that sends `X-Forwarded-For` while `trusted_proxies` is empty is unknown too, and
warns BUSBAR-4036: **set `trusted_proxies` when an ingress fronts busbar**, or every user shares the
ingress's budget. IPv4-mapped IPv6 peers are their IPv4 address. Cost of a wrong list: listing an
address you do not control lets its sender claim any client address and so avoid the per-source
limit; leaving the ingress out makes all users share one budget. A bad entry, or a header other than
the two, is refused at boot. Both keys are **boot-time** (restart to apply; an edit is reported as
pending restart). Before 1.6.0 they were `advanced.trusted_proxies` and `advanced.forwarded_header`.

### `shutdown`

The shutdown drain budget (20 s, starting when listener draining begins) is a fixed engine
constant, not configuration. A quarter of the drain
is a reserve: requests are cut at three quarters, then spend is settled, the audit tail sealed, the
journal flushed and the writer retired inside the reserve. A second signal ends the drain at once.
The exit is `0` when the writer retired, `75` when the writer did not retire but every completed
request's spend is durable, and `70` when some completed spend is not durable (listed on stderr as
evidence). Any requests still running at exit are listed on stderr as `open_at_exit`.

`shutdown.deregister_delay` is the readiness propagation allowance before that drain: when the
engine is told to stop, it first reports itself not ready (`/readyz`) for this long, so a load
balancer stops sending traffic, and only then starts draining.

```yaml
shutdown:
  deregister_delay: 10s
```

**Default: none.** Left out, draining starts at once, as in v1.5.5, which had no such interval. The
engine cannot know your load balancer, so the number is yours to state: the balancer's health-check
period times the number of failed checks before it removes a target. Worked example: an AWS target
group checking every 5 seconds with an unhealthy threshold of 2 needs `5s x 2 = 10s`; a Kubernetes
Service whose endpoints drop on the first failed readiness probe with `periodSeconds: 5` needs `5s`.
Accepts duration strings from `0s` through `300s` inclusive (`5m` is also 300 seconds). Invalid
values are refused, never clamped. Safety shutdowns skip the interval.

The value is captured at boot. Edit it through the configuration document; a stored change is
reported under `/shutdown/deregister_delay` as pending restart and leaves the running process's
allowance unchanged. `PUT /config/settings` does not expose this field. An old
`advanced.shutdown.deregister_delay` key is carried here with one warning line, and a stamped
configuration that states no interval gets one warning line at boot saying the default is none and
how to set it.

An operator signal or released admin restart first marks `/readyz` unready while listeners and
credential refresh continue through the allowance, then begins the full fixed 20-second drain.
Persistence safety shutdown bypasses the allowance; a second signal also expires the drain.
Repeated operator requests cannot extend either interval. Reserve at least
`deregister_delay + 20s + 6s + operator margin` in the process supervisor. The six seconds covers
the existing bounded exit handover.

### `node`

`node.id` names this node's stable identity, the one it keeps across restarts (the node roster
shows it as `stable_id`), beside the fresh incarnation (`node_` + 16 hex) each boot takes. The
audit chain is named by the stable identity, so a restart continues it. One running process holds
the identity at a time, so the chain never forks; a node that keeps no identity across boots starts
a new chain at each boot.

```yaml
node:
  id: edge-1
```

**Default: unset.** Left out, the node keeps the identity its data directory (`BUSBAR_DATA_DIR`)
holds in the file `node-identity`: minted at its first boot as `nid_` + 32 hex and read back at
every later one. With no data directory a node takes a new identity at every boot when `node.id`
is unset; when `node.id` is set, that id is used on each boot, and since nothing is kept a change
of `node.id` between boots is then not detected.

The value takes 1 to 63 characters of lowercase letters, digits and `-`, and starts and ends with a
letter or a digit. The prefixes `node_` and `nid_` are reserved for the identities the engine
generates and are refused, as is `admin`, the closed audit chain a 1.5.5 store carried. A value
outside these rules refuses the configuration as [BUSBAR-1058](/docs/1.6/errors/BUSBAR-1058/) at
`--validate`, at startup and in the admin document
edit.

The first boot with `node.id` set keeps that id in the data directory, exactly as it keeps a
minted one. From then on the data directory's identity is the node's:

- `node.id` unset: the kept identity is used.
- `node.id` equal to the kept identity: the node boots.
- `node.id` different from the kept identity, because the data directory is another node's or
  because `node.id` was changed between boots: the boot is refused as
  [BUSBAR-1059](/docs/1.6/errors/BUSBAR-1059/), naming both identities. The configuration never
  wins and the kept identity is never rewritten. Remove `node.id` (or set it to the kept identity)
  to boot as this node, or point `BUSBAR_DATA_DIR` at the data directory of the node `node.id`
  names. To give a node a new identity on purpose, start it on a new data directory.

Two live processes cannot run as one identity: the second is refused at boot as
[BUSBAR-1056](/docs/1.6/errors/BUSBAR-1056/). The value is read at boot only; an edit through the
configuration document is reported under `/node/id` as pending restart.

### `telemetry.response_headers`

The response headers Busbar adds itself. The fingerprinting headers (`server_timing`,
`route_policy`) are opt-in, off by default. The standard security headers
(`strict_transport_security`, `content_type_options`) are on by default. Every key is
restart-to-apply, and no added header ever replaces one the answer already carries (an upstream's
own, or one an engine page sets).

```yaml
telemetry:
  response_headers:
    server_timing: true   # `Server-Timing: busbar;dur=<ms>`
    route_policy: true    # `x-busbar-route-policy` / `x-busbar-route-target`
    strict_transport_security:   # these are the defaults
      enabled: true
      max_age: 31536000
      include_subdomains: false
      preload: false
    content_type_options: true   # the default
```

| Key | Type | Default | Header |
|---|---|---|---|
| `strict_transport_security.enabled` | bool | `true` | `Strict-Transport-Security` on every answer over a TLS listener, never over plaintext (RFC 6797 §7.2). `false` sends none. |
| `strict_transport_security.max_age` | integer (seconds) | `31536000` | The `max-age` directive. `0` tells browsers to forget the policy. |
| `strict_transport_security.include_subdomains` | bool | `false` | Adds `includeSubDomains`: every subdomain of the host becomes HTTPS-only in the browser too. |
| `strict_transport_security.preload` | bool | `false` | Adds `preload`. Browser preload lists also require `include_subdomains` and a `max_age` of at least one year; Busbar sends what you set. |
| `content_type_options` | bool | `true` | `X-Content-Type-Options: nosniff` on every answer, plaintext or TLS. |

When to change them: turn on `include_subdomains` and `preload` only when every subdomain of the
name callers use is served over HTTPS. Behind a TLS terminator Busbar's listener is plaintext, so it
sends no HSTS there: set it on the terminator. Busbar adds no `X-Frame-Options` or `Referrer-Policy`:
its answers are API answers, and the HTML pages it serves itself (the operator consent and login
pages) set their own.

`route_policy` adds `x-busbar-route-policy: <route id>` and `x-busbar-route-target: <member>` to a
data-plane answer core routed (the 1.5.5 transparency headers).
The member is the name you wrote, never a URL, host, credential or key id. Off by default for the
same fingerprinting reason as `server_timing`, and restart-to-apply like it.

`server_timing` adds `Server-Timing: busbar;dur=<ms>` to every response: the engine's own added
latency in milliseconds (request time minus the upstream round trip). When to change it: to measure
the engine's overhead. Cost: it tells any client, authenticated or not, that the response came
through Busbar, so it is off by default. It is **restart-to-apply**: the header is baked into router
middleware composition at boot, so a stored change (`reload_to_apply` flags it) acts on the next
restart. Before 1.6.0 it was `advanced.response_headers.server_timing` (and before 1.5.3
`observability.emit_server_timing`); the old `advanced` key, in a document or a
`PUT /config/settings` body, is carried here with one warning line. Full catalogue:
[observability.md#response-headers](observability.md#response-headers).

### `outbound`

How the engine dials out. Every key is **boot-time** (restart to apply; an edit is reported as
pending restart).

```yaml
outbound:
  block_private_addresses: true     # the destination guard refuses private/loopback dials (global switch)
  proxy_resolution: local           # local (engine resolves and judges) or proxy (proxy resolves)
  http1_only: false                 # speak only HTTP/1.1 upstream
  h2_prior_knowledge: false         # speak HTTP/2 without negotiation, cleartext included
  tls: { roots: bundled }           # the outbound TLS trust store, below
```

Before 1.6.0 these were `advanced.block_private_addresses`, `advanced.proxy_resolution`,
`advanced.upstream_http1_only`, `advanced.upstream_h2_prior_knowledge` and `advanced.tls`; an old
key is carried here with one warning line. The HTTP transport still receives the two protocol
switches under the settings paths its own schema names (`advanced.upstream_http1_only`,
`advanced.upstream_h2_prior_knowledge`): only the operator's key moved.

**`http1_only`** pins the client that talks to providers and other upstreams to HTTP/1.1. By
default TLS dials negotiate HTTP/2 or HTTP/1.1 by ALPN and cleartext dials speak HTTP/1.1. When to
change it: an upstream or middlebox that handles HTTP/2 badly. Cost: no HTTP/2 multiplexing.
**`h2_prior_knowledge`** speaks HTTP/2 directly, with no negotiation, including to cleartext
(`http://`) upstreams: the one way to reach an h2c-only upstream. Cost: a far end that does not
speak HTTP/2 fails. Both can be `true`; `http1_only` wins (the rule lives in the HTTP transport,
`door::offer_for`). `BUSBAR_UPSTREAM_HTTP1_ONLY` and `BUSBAR_UPSTREAM_H2_PRIOR_KNOWLEDGE` in a 1.5.5
launcher are applied over these keys, as 1.5.5 applied them, with one `BUSBAR-3029` line each.

**`block_private_addresses`** (default `true`): the destination guard refuses outbound connections
to a destination that is, or resolves to, a private, loopback, link-local or similar address (see
below). It is a **global** switch: with `false`, a request that can name a destination can make the
engine connect to services inside your network. Prefer per-registration private reach (a
registration's or provider entry's own `allow_private: true`, or a plugin instance's `private_reach`), which
opens only that entry's configured origin. Cloud-metadata addresses stay refused whatever this says.

**`proxy_resolution`**: when outbound connections go through `HTTPS_PROXY` / `HTTP_PROXY` /
`ALL_PROXY`, `local` (default) has the engine resolve the name, judge every address, and tell the
proxy the judged address; `proxy` sends the name and, when the name does not resolve on the engine
host, leaves the address check to the proxy. When to change it: split-horizon DNS where names
resolve only at the proxy. **Risk with `proxy`:** the destination guard cannot judge an address it
never sees.

**Operator opt-out, scope of `block_private_addresses: false`.** The switch opens private reach in every
egress class to hosts a runtime plugin chooses, not only to hosts you wrote. Leave it
`true` when any dropped-in plugin is enabled; `busbar --validate`, every boot and every apply print one warning
when it is `false` (saying so when `plugins.enabled` is `true` too). With `proxy_resolution: proxy` and a proxy selected for the target, a
name that does not resolve on the engine host (no answer, or the lookup failed) is handed to the proxy
as `name:port` without the engine judging an address (`ProxyResolution::Proxy`): that is an operator
mode, and the proxy's own egress policy is the only check on that origin. Core still judges the name
itself first (literals, alternate encodings, metadata and localhost names), every address a name does
resolve to, and the proxy hop itself, in the operator-infrastructure class (2). The egress proxy you configure
is your own infrastructure: it is reached even on a private or loopback address with no allowlist entry (cloud
metadata and link-local stay refused), and that never lends reach to the destinations dialled through it. The unspecified addresses (`0.0.0.0`, `::`), the limited broadcast `255.255.255.255` and multicast
(`224.0.0.0/4`, `ff00::/8`), also in their IPv4-mapped, -compatible and NAT64 forms, are refused in
every egress class and under a registration's `allow_private`, whatever this switch says.

**The destination guard.** One check applies to every outbound connection busbar makes (provider
upstreams, token endpoints, health probes, export sinks, plugin fetches, plane and plugin dials). It
refuses a destination in every egress class when it is, or resolves to, a private (RFC 1918),
loopback, link-local, CGNAT, IPv6 unique-local (`fc00::/7`) or IPv6 site-local (`fec0::/10`)
address, whoever wrote it: a URL in `config.yaml` is not consent. Only the operator's allowlist admits
one: a provider's or plane registration's own `allow_private: true` (that entry's configured origin), or a
plugin instance's `private_reach` (each origin listed; this covers identity providers, secret services,
directories, stores, exporters and hooks). A refused call or instance open logs BUSBAR-5051, naming the host and
the allowlist key. Neither grants arbitrary requests permission to the same hostname.
A cloud-metadata address is refused for every destination, configured ones included (a configured
name that later resolves to one is refused). The check runs after name resolution, and the
connection is made to the address that was checked; an IP address written in a URL is checked as
that address. Through an HTTP(S)/ALL_PROXY CONNECT proxy, the target is still checked by address:
busbar resolves the target, judges every address it answers, and the CONNECT names the judged
address, so the proxy dials exactly what was checked (a name that does not resolve locally is
refused). BUSBAR-3149 states the posture at boot (proxy endpoints without credentials, `NO_PROXY`,
the mode) and writes a `config.egress_proxy` audit record. Cloud metadata (the built-in metadata
names and addresses, IPv4 and IPv6 link-local, and `security.blocked_metadata_hosts`) is refused in
every egress class and nothing admits it. Of the 1.5.5 keys, `security.blocked_metadata_hosts`
still loads and extends the same check; `security.allow_metadata_hosts`,
`security.allow_all_metadata` and `providers.<p>.allow_metadata_hosts` are retired and refused
(BUSBAR-3136).

**One guard governs every outbound connection, plugins included.** No plugin and no transport
dials on its own: a plugin declares what it needs (a transport and an egress class), and busbar's
connector resolves the name, applies this check to every answered address, and lets the transport
open only the address it checked. So the guard governs an export sink, a hook's outbound call, an
identity provider fetch, a plane's upstream (an MCP server, an A2A agent) and every other plugin
dial alike. There is no global hostname allowlist: a plane registration that must reach a
private target carries its own core-owned `allow_private` on its declared registration. The
connector restricts this grant to that selected route's origin (a provider's to its configured
origin); other requests, strict JUDGE/OPEN_WEB checks,
redirects to other origins and callbacks cannot borrow it. `advanced.allow_destinations` is
removed: a configuration that still carries it loads, the key is ignored (it grants nothing and is
never written back) and one warning line says so. The scheme a
destination may use is part of the same check: an export sink or hook on the `loopback-allowed`
class takes `https://`, or plaintext `http://` only to loopback; an `open-web` destination (a
webhook sink, an identity provider's documents) takes `https://` only. The scheme rule is not a reach: an
export sink or hook on loopback still needs its instance's `private_reach` (`http://localhost:4318`, for
example).

**Instance private reach: `private_reach`.** A registration's `allow_private` grants private reach to that
registration's route; `private_reach` is the same consent for a plugin instance (a `store`, a `secrets.<name>`,
an `identity-providers.<name>`, a `hooks.<name>` or an `export.<name>` block). It sits beside `module`, is
core's (never part of the plugin's settings), and lists exact origins:

```yaml
identity-providers:
  mcp-oauth:
    module: busbar-auth-oauth
    private_reach: ["https://idp.internal:8443", "https://mcp.internal"]
    settings: { ... }
```

- Absent or `[]`: no lift; every dial the instance makes to a private or loopback address is refused
  (BUSBAR-5051), whatever egress class the plugin states (operator infrastructure and loopback-allowed included).
- Each entry is an exact origin, `https://host[:port]` (the port defaults to 443): no path (not even a
  trailing `/`), query, userinfo, wildcard, CIDR or IP range. `http://host[:port]` (port 80 by default) is
  admitted only for a loopback host (`localhost`, `127.0.0.0/8`, `[::1]`) and needs the instance's
  `insecure_transport: { accept: plaintext, reason: "..." }` as any plaintext dial does. A malformed or
  repeated entry refuses the configuration (BUSBAR-3166), naming the entry's path.
- `tcp://host:port` (the port is required) names an OPEN at that exact authority in any TLS mode: a database
  (`tcp://10.0.0.5:5432`), a cache or a directory (`tcp://ldap.corp.internal:389`) that upgrades in band
  (STARTTLS) or speaks plaintext. It never covers an `http(s)` fetch, takes no wildcard, and plaintext on it still
  needs the instance's `insecure_transport`.
- One non-exact form exists, on loopback alone: `http://localhost:*`, `http://127.0.0.1:*` or `http://[::1]:*` (or
  `https://`) is any port on that loopback host, for a test or development server that binds a random port.
  Every other entry is an exact origin.
- Each entry must be the origin of a FETCH or OPEN endpoint the instance declares at `check`; an entry it does
  not declare refuses the instance at its open (BUSBAR-3166), naming the instance, its module and the entry.
  A loopback any-port entry needs at least one declared target on that same host (any port) with the same
  scheme; `http://127.0.0.1:*` with no declared `127.0.0.1` target is refused.
- **The implicit instance of an upstream form.** `upstreams.<n>.auth: {connection: {..}}` may carry
  `private_reach` and `insecure_transport` for the `upstream-<n>-outbound` instance Busbar opens for it. Busbar
  takes both keys off the form (they are never forwarded to the auth module) and judges them as the same keys
  beside a `module`; its warnings and audit rows name `<plane>.<registration>.auth.connection`.
- **The lift.** A dial by that instance whose target, as the dial locates it (its `host:port` and whether it is
  TLS from the first byte; for a `tcp://` entry, an OPEN at that authority in any TLS mode), equals an entry may
  reach a private or loopback address: an `https` or `tcp` origin is judged in the operator-infrastructure class;
  an `http` origin, and any origin written on loopback (the any-port form included), in the loopback-allowed class,
  so such a lifted dial still reaches a loopback address only. It reads "any path on a declared authority,
  nothing else": a URL taken from a response header or a document is lifted only when it names one of these
  exact authorities, and an endpoint discovered on another authority (a token endpoint on another host, for
  example) keeps its stated class and the public-only rule. It is never a class a plugin can state.
- **Never lifted.** Cloud-metadata names and addresses, an obfuscated IPv4 encoding, link-local IPv6, the
  unspecified, broadcast and multicast addresses and the node's own listeners stay refused, by the destination
  guard's unchanged code. Every dial judges the addresses the name resolves to at that dial, so a name that
  starts resolving to `169.254.169.254` (DNS rebinding) is refused at its next dial.
- **Visibility.** Every boot and kept reload logs one BUSBAR-3165 warning per instance that has a
  `private_reach`, naming its origins, and writes one `config.private_reach_granted` audit row with resource
  `<kind>:<instance>:reach=<origin>,<origin>`; a reload that removes the key writes one
  `config.private_reach_removed` row (`<kind>:<instance>`). Each dial admitted under the lift is counted in
  `busbar_egress_private_reach_total{instance}`. Changing the key is a configuration write, which takes the
  admin's full scope, as a change to `allow_private` does.
  An upstream form's implicit instance is logged and audited the same way, with resource
  `registration:<plane>.<registration>:reach=<origins>`, at every boot and reload that opens it.
- **Upgrade from 1.5.5.** 1.5.5 reached these hosts with no allowlist. Standalone `busbar-migrate` writes the entry
  for every endpoint an instance's settings name whose host is, or resolves to, a private or loopback address
  (`https://host:port`, `http://` on loopback, `tcp://host:port` for a database or directory URL), and
  `allow_private: true` for every such provider; each entry is one report line and one
  `migrate.private_reach_added` audit row. A plaintext `http://` endpoint on a private host that is not loopback
  cannot be listed: serve it over `https://`. A deployment already running a 1.6.0 pre-release does not rerun the
  upgrade: add the keys by hand.

### Advanced settings reference

Every key an operator can write under `advanced:`, in one place. The whole block is optional;
leaving a key out gives the default shown. `advanced` refuses keys it does not know (a typo is a
boot error, never ignored), except the old keys listed after the table, which an old configuration
may still carry. "Applies" says when a change takes effect: **on apply** means a configuration
apply (the next published configuration generation) is enough.

| Key | Type and unit | Default | Allowed range | What it does | Applies |
|---|---|---|---|---|---|
| `advanced.wait_for_commit` | boolean | `false` | `true` / `false` | Whether a metered response's last byte waits until its audit line is committed. Administrative changes always wait. | on apply (next generation) |
| `advanced.usage_flush_interval_ms` | integer, milliseconds | `100` | 1 to 946,080,000,000 (30 years); `0` is raised to 1 with one warning | How often in-memory usage and budget counters are written out. | on apply |
| `advanced.worker_threads` | positive integer, data-plane workers | one per CPU core the process may use (its CPU affinity and, on Linux, its container CPU limit) | 1 or more, at most 128 run; `0`, a negative number or a non-number is refused, naming the key | How many data-plane workers the engine runs. `BUSBAR_WORKER_THREADS`, when set to a positive integer, wins over it; it wins over `TOKIO_WORKER_THREADS`, as in 1.5.5. Not in `PUT /config/settings`. | on restart |

Old keys under `advanced`, accepted from an old configuration (file, `PUT /config/settings` body,
stored overlay or document edit), never written back, one warning line each:

| Old key | 1.6.0 |
|---|---|
| `advanced.rate_sweep_interval` | Removed: the usage writer's tick sweeps the budget tables. |
| `advanced.allow_destinations` | Removed: a registration's own `allow_private`. |
| `advanced.shutdown.deregister_delay` | Moved to [`shutdown.deregister_delay`](#shutdown) (default now none). |
| `advanced.trusted_proxies` | Moved to [`client_address.trusted_proxies`](#client_address). |
| `advanced.forwarded_header` | Moved to [`client_address.header`](#client_address). |
| `advanced.response_headers.server_timing` | Moved to [`telemetry.response_headers.server_timing`](#telemetryresponse_headers). |
| `advanced.block_private_addresses` | Moved to [`outbound.block_private_addresses`](#outbound). |
| `advanced.proxy_resolution` | Moved to [`outbound.proxy_resolution`](#outbound). |
| `advanced.upstream_http1_only` | Moved to [`outbound.http1_only`](#outbound). |
| `advanced.upstream_h2_prior_knowledge` | Moved to [`outbound.h2_prior_knowledge`](#outbound). |
| `advanced.tls` | Moved to [`outbound.tls`](#advancedtls). |

#### `advanced.wait_for_commit`

Decides whether a metered response's last byte is released before or after a record of that
response is committed.

- `false` (the default): the response is released as soon as the transport has it. Nothing on the
  request signs or waits for the store's commit of its own line. The request's audit line is
  built and its content hashed on the request path, then staged in the node's audit book under a
  short lock that every core of the node shares (it covers the clock read, the link trailer and
  the stage). One background flusher writes every core's lines in a single group commit every
  `advanced.usage_flush_interval_ms`. A hook that is handed request content or identity is the one
  exception that waits: its content-access record is committed before the hook is called, and a
  failed commit refuses the request (see [hooks](hooks.md)). A refused request that names
  nobody (bad credential, no route) writes no line of its own. Each core counts such refusals by
  (listener, step, reason, status), and each flush writes one line per count that is not zero:
  "N requests refused for reason R on listener L between T1 and T2".
- `true`: a metered response puts one line in its core's outbox, asks the flusher to flush at
  once, and releases its last byte only after the group commit that holds that line. If the
  response's deadline passes first, the response is not released. A verified answer on a route
  that opens no unit (a listing) is not metered: its one line is staged and never waited for, in
  both modes.

Administrative changes (configuration edits, key changes, every operator action through the admin
API) are acknowledged only after their record is committed, whatever this is set to.

The value belongs to the configuration generation a request was admitted under. A changed value
applies on a configuration apply, with no restart, and only requests admitted under the new
generation see it. A request never sees it change while it runs.

When to change it: set `true` when you must be able to prove that every answer a client received
has a committed record, for example under an audit obligation. Leave it `false` for the lowest
latency.

Cost: with `true`, every request is slower by the time the commit takes, and that time is added to
every answer. With `false` there is no added wait.

**What can be lost with `false`:** if the engine crashes (kill, power loss), audit lines still in a
core's outbox can be lost even though their clients already received answers. That covers lines
handed over since the last group commit, at most one flush interval (100 ms by default; for audit
lines the flusher clamps the interval to 1 to 1,000 ms) while the store commits, or one interval
plus 2 seconds while it cannot (see below), and the refusal counts of that window.
This setting does not decide how money is recorded. Spend and request counts follow
`advanced.usage_flush_interval_ms` below in both modes. On a normal shutdown the flusher makes one
last flush when shutdown begins.

**When the flusher cannot commit** (store down, disk full) for longer than the stall limit (the larger of 2 seconds and three flush intervals), new
billable requests are refused with the "durability unavailable" refusal, and `BUSBAR-2060` is
logged once. Service resumes by itself after the next good commit. See
[operations.md](operations.md#audit-flusher-stall).

```yaml
advanced:
  wait_for_commit: true
```

#### `advanced.usage_flush_interval_ms`

How often the engine writes its in-memory usage and budget counters to the store, in milliseconds.
Between writes the counters live only in memory. The writer reads this before each wait
(`crates/busbar-kernel/src/governance/mod.rs`, `run_budget_flusher`), so a value changed through
`PUT /config/settings` or the configuration document is used from the next wait on: the wait
already in progress when the change is applied is the last one on the old value. It applies on a
configuration apply, with no restart.

When to change it: lower it to shrink the window of lost spend after a crash; raise it to write
to a slow store less often. Cost: a lower value means more writes to the store; a higher value
widens the loss window.

**What can be lost:** on a crash (kill -9, power loss) up to this many milliseconds of accrued
spend and request counts while the store commits. While it cannot commit, billable requests are
refused only once the flusher has been unable to commit for the stall limit, the larger of
2 seconds and three times this interval (`BUSBAR-2060`), so a crash during such a stall can lose
up to this interval plus the stall limit of answered requests' spend, request counts and
audit lines, and those of requests admitted before the refusal began that finish after
it. A graceful shutdown flushes fully. The code refuses values above
946,080,000,000 ms (30 years). The shortest interval is 1 ms: the writer waits on the runtime's
timer, which has a resolution of one millisecond, and a wait of `0` would make the writer loop with
no pause. A configured `0` is therefore converted to 1, with one warning line (`BUSBAR-3117`) at boot
and on every configuration apply; nothing is refused. The store has no commit period of its own that
would set a higher floor.

```yaml
advanced:
  usage_flush_interval_ms: 50
```

#### Removed: `advanced.rate_sweep_interval`

No longer a setting. Budget counters are kept in memory in tables; on every tick of the usage
writer (`advanced.usage_flush_interval_ms`), right after it writes, the engine releases every entry
that holds nothing unwritten and whose window has passed (at most 31 days, the longest window a
budget has). No admission pays for it, and a table no request touches is swept like any other.

A configuration that still carries the key (in `config.yaml`, a `PUT /config/settings` body, a
stored settings overlay or an admin document edit) loads and applies as before: the value is
ignored, never written back, and one warning line says so at boot and on every apply:
`advanced.rate_sweep_interval is no longer a setting and is ignored: ...`. Delete the line when
convenient.

#### `advanced.worker_threads`

The number of data-plane workers, read once at start. In order, the first that is set decides,
as in 1.5.5:

1. `BUSBAR_WORKER_THREADS`, when it is a positive integer;
2. `advanced.worker_threads`;
3. `TOKIO_WORKER_THREADS`, when it is a positive integer;
4. one worker per CPU core the process may use: the operating system's answer
   (`std::thread::available_parallelism`), which counts the process's CPU affinity and, on Linux,
   the container's CPU limit (cgroup v1 or v2 quota), so a pod with a 2-CPU limit on a 64-core node
   runs 2 workers.

The key must be a whole number of 1 or more: `0`, a negative number or a non-number is refused when
the configuration is read, naming the key. A stated count (key or variable) starts that many data
workers, as 1.5.5 did, also more than the CPU cores (the workers past the core count are not pinned
to a core), but never more than 128 (one engine, one limit, every source, as in 1.5.5): a stated
count above 128, from the key or either variable, runs 128 and is said once at start ("stated N,
running 128", naming its source); it is not refused, so a 1.5.5 configuration that stated 256 still
boots. On Unix each worker is its own thread, runtime and listening socket, which is what the limit
protects. Each launch variable that is set is said once at start
(`BUSBAR-3029`), never echoing its value; one that is not a positive integer is not read and the
next source decides. The `busbar starting` line states the count of the file (`data_workers`); a stored
overlay that sets another is said in a `config overlay: data_workers=<n>` line, and is the one that runs.
Footprint-sensitive sidecars set 1 or 2.

```yaml
advanced:
  worker_threads: 2
```

The count cannot change on a running engine: `PUT /config/settings` refuses the key as an unknown
field, as 1.5.5 did, and a document edit or a reload that changes it is reported as pending a
restart (`/advanced/worker_threads`) and takes effect at the next restart. On upgrade, a 1.5.5
value is carried unchanged; a 1.5.5 `worker_threads: 0`, which 1.5.5 ignored, is removed with one
report line, so the default count runs as before.

<a id="advancedtls"></a>

### `outbound.tls`

The **outbound TLS trust store** (`advanced.tls` before 1.6.0; the old key is carried here with
one warning line): one place that decides which certificate authorities, key pins and client
identity every outbound TLS connection busbar makes uses (providers, token endpoints, export sinks,
plugin needs, plane members, stores that upgrade to TLS). Plugins no longer carry their own CA
settings. TLS verifies the certificate and host name by default. An instance can explicitly accept
`unverified_tls` in its own `insecure_transport` block with a reason. When to change it: a private certificate authority or a pinned partner. Cost:
`roots: none` refuses every TLS dial no anchor covers.

```yaml
outbound:
  tls:
    roots: bundled                  # bundled (default, 1.5.5's Mozilla set) | system | none
    trust_anchors:                  # CAs trusted for every destination, on top of roots
      - { file: /etc/busbar/ca/corp-root.pem }
    destinations:
      - match: ldap.corp.internal   # exact host, *.domain, IP or CIDR
        trust_anchors: [ { env: LDAP_CA_PEM } ]
        include_roots: false        # default: these anchors REPLACE roots + trust_anchors for this host
      - match: ccp.corp.example.com
        pin_spki_sha256: sha256/4Bm1...=        # checked on top of verification (`verify: pin` trusts the pin alone)
        client_identity: { cert: { file: /etc/busbar/ccp.crt }, key: { file: /etc/busbar/ccp.key } }
```

* **`roots`**: `bundled` is the Mozilla root set busbar ships (1.5.5 parity). `system` reads the
  operating system's CA bundle once at boot (`SSL_CERT_FILE` / `SSL_CERT_DIR` when set, else the
  distribution's bundle file); expired, non-CA and unreadable entries are dropped with one
  BUSBAR-3147 warning carrying the count, and an empty bundle refuses the boot (BUSBAR-3140).
  `none` trusts only what `trust_anchors` and matching `destinations` list; a TLS dial no anchor
  applies to is refused (BUSBAR-3140), a pinned one included (never a panic).
* **Selection** is by the host the destination guard judged for the dial: never by a name a
  plugin offers for SNI, never by a proxy hop. Name entries match name dials; IP and CIDR entries
  match only IP-literal dials. A dial matching several entries trusts the union of their anchors.
  A matching entry that lists anchors **replaces** `roots` and `trust_anchors` for that dial unless
  `include_roots: true`. An entry that lists only a pin or a client identity keeps the base set.
* **Sources** are `{ file: <path> }`, `{ env: <NAME> }` or inline PEM. This is core's own TLS
  source grammar, not secret shorthand: it needs no secret module. A secret-store reference is
  refused: the store is built before any secret plugin is reachable, and a CA is public. Client
  identity keys are read by core and never handed to a plugin.
* **Validation at boot** (every operator anchor): the PEM parses and holds only certificates; each
  is an X.509 v3 CA (`basicConstraints CA:TRUE`, and `keyCertSign` when `keyUsage` is present);
  `notBefore` (five minutes' tolerance) `<= now < notAfter`; rustls accepts it. A failure refuses
  the boot with BUSBAR-3137 naming the key, the index, the source and the destination it scopes.
  A self-signed server certificate (`CA:FALSE`) is not an anchor: list the CA that issued it.
  Malformed entries are BUSBAR-3148; a wildcard over a single label (`*.internal`) is BUSBAR-3145.
* **Fingerprints and audit**: every accepted anchor logs one BUSBAR-3138 line (SHA-256 of the DER,
  subject, issuer, notAfter, scope) and writes one `config.tls_trust_anchor` audit record; the base
  set logs its count and a SHA-256 over the sorted set.
* **Runtime**: the store is boot-time (restart to apply). An hourly sweep withdraws an anchor past
  its notAfter from new connections (BUSBAR-5048, audited; a dial whose matching entry has no anchor
  left is refused), repeats the 30-day expiry warning daily (BUSBAR-3139), and warns once per change
  when an anchor file's contents differ from what was loaded (BUSBAR-5049, audited).
* **Revocation**: no CRL or OCSP checking in 1.6.x.

**Rotation runbook.** List the new CA beside the old one (two `trust_anchors` items, or two
anchors on the entry), validate (`busbar --validate`), restart, confirm the new BUSBAR-3138
fingerprint, move the servers to certificates from the new CA, then remove the old anchor and
restart again.

**The plaintext rule** (every transport, carriers that upgrade later included: postgres,
valkey/redis, mysql, ldap, vault over `http://`): a connection without TLS is admitted only to an
instance whose own block carries `insecure_transport: { accept: plaintext, reason: "..." }` (BUSBAR-3160). A provider's token endpoint is dialled by the outbound auth binding Busbar opens for it, which no block names: its acceptance is `providers.<name>.insecure_transport`, admitted for a loopback `token_url` only; a provider with no `token_url` gives that binding no acceptance (verified TLS only). That key is the provider connection's own acceptance: it judges the provider's data dials as well, and no other provider's. Every acceptance, of any instance kind, is logged at every boot and every kept reload (BUSBAR-3162) and writes a `config.insecure_transport_accepted` audit row whose resource is `<kind>:<instance>:accept=<words>`, the kind one of `store`, `secret`, `identity-provider`, `hook`, `export`, `provider` or `plane` (for example `secret:vault:accept=plaintext,unverified_tls`). A reload that drops the acceptance of a store, secret, identity-provider, hook, export or provider instance writes one `config.insecure_transport_removed` audit row whose resource is `<kind>:<instance>`. No loopback address or name is exempt: a local server without TLS needs the same acceptance. A credential sent in clear to a loopback address is admitted only under that acceptance (`accept: plaintext`); loopback is judged on the resolved addresses, never on the name, the dial never goes through the egress proxy, and the admission writes one `egress.credential_in_clear_admitted` audit record, naming the instance and the address, at the first such dial of each of the instance's connections to each loopback address: later dials to the same address write none, and a configuration that declares the connection again writes it again at its first dial. `plaintext: true` on an `outbound.tls.destinations` entry is refused, naming this acceptance. A
carrier that negotiates TLS in-protocol (a postgres SSLRequest, LDAP StartTLS, a MySQL SSLRequest)
may make one cleartext write of at most 64 bytes before its upgrade; anything else in clear to a
non-admitted host is refused. Credentials are never sent in clear to a host that is not loopback,
whatever an entry says. Postgres `sslmode=prefer`, `sslmode=allow` and a missing
sslmode are refused (encryption required); valkey
`#insecure` is refused. The upgrade rewrites none of this: it refuses with the line to add (see
[transport security](migration-1.6.md#transport-security)).

Every refused dial writes one rate-limited BUSBAR-5051 line and one `egress.dial_refused` audit
record; every TLS verification failure writes one BUSBAR-5047 line and one
`egress.tls_verification_failed` record naming the host, the trigger, the matching entries and the
anchor fingerprints in force (never certificate bodies). Both are written at most once a minute per
host and reason (a TLS failure's reason is its trigger), and all of them together within one budget
of 1024 records a minute; every repeat held in between is counted and stated on the next record as
`suppressed=<n>`, and what no host's own record states (a held count whose minute is over, the
records the budget refused) is written in one `dest:*` summary record with `suppressed=<n>` and
`over_budget=<n>`, at the latest at shutdown.

### `providers_file`

Top-level pointer to the provider catalog. Relative paths resolve against the config.yaml directory;
absent ⇒ `providers.yaml` next to config.yaml; if that default file does not exist the catalog is empty (logged at info, naming the path), which suits an admin-only deployment that configures no provider. Boot never creates that file; standalone `busbar-migrate` records the absence, and a providers.yaml that appears while that upgrade is still in progress is refused as a changed document. A file named by `providers_file:` or `--providers` must exist, or boot is refused. The `--providers <path>` CLI flag (1.6.0) overrides this
key. The two-file model is unchanged. This just names the catalog that config.yaml's `providers:` map
references.

```yaml
providers_file: providers.yaml
```

### `log`

Top-level console log filter (1.6.0); logs always go to stderr. A filter is one level (`error`,
`warn`, `info`, `debug`, `trace`, or `off`) or comma-separated `target=level` directives with at
most one bare level, which covers every target no directive names, e.g. `busbar=debug,hyper=warn`
or `info,busbar::request=debug` (the per-request `request finished` summary alone). Absent ⇒
`info`.

The key is reloadable: an admin apply or `POST /config/reload` that changes it takes effect without
a restart. The `--log <filter>` flag overrides it for one run, and a reload does not replace the
flag. A value that is not a filter never refuses the configuration or the boot: it is one warning
naming the key, the value, why and the accepted grammar, and the filter in force stays (`info` at
boot, the previous filter on a reload). The admin configuration read shows the `log` section:
`configured`, `in_force`, `source` (`default`, `config` or `flag`) and `flag_overrides`.
`RUST_LOG` is not read. See [Observability](observability.md).

```yaml
log: info,busbar::request=debug
```

---

## Fixed engine resource budgets

These limits are engine constants, not configuration keys. Admitted request-body payload and covered output buffers
share a **256 MiB** process budget. Of that total, **32 MiB** is reserved for the dedicated operator listener. Each incoming body
piece is charged before it is queued; the charge remains until the request ends,
including while its body is assembled and dispatched. Exhaustion refuses the
stream with **503**; the configured per-request body limit still uses **413**.
The budget counts charged buffer bytes and excludes allocator overhead.

Datagram claim doors share a process-wide maximum of **1,024 associations** and
allow at most **64 associations per claim door**. Capacity is reserved before an
association is installed and released on failed installation or close. An
association expires after **300 seconds**, even when its transport supplies no
deadline. Exhaustion refuses association admission. Expiry closes the association;
clients must establish a new one.

Root data and admin stream listeners hold at most half of what the process
open-files limit leaves at boot as concurrent connections (see [`listen`](#listen)). Framed request-body collection uses the same read bounds as
the admin HTTP listener: at least **1 KiB/s** averaged over the read after a
**10-second** grace period, plus a total read deadline derived from the current
translation-body byte cap divided by 1 KiB/s. The inter-piece timeout still
applies. Periodic small pieces cannot reset the total deadline or bypass the
throughput floor; a violation refuses the request as deadline exceeded.

The native listener requires the first complete request headers within
`limits.request_body_read_timeout_secs` (default **30 seconds**) of opening the connection.
For plaintext this window starts at TCP accept and includes worker handoff.
For TLS the handshake timeout starts at TCP accept, and the first-header window starts
when the handshake completes.
Silent sockets, partial protocol prefaces, HTTP/2 control frames and incomplete
headers do not extend that deadline. The first HTTP/1 request shares this one
window with protocol detection; subsequent HTTP/1 header-read behavior is unchanged.

After its first request, an HTTP/2 connection closes after **30 seconds with no
active requests**. A request remains active while its handler runs or either its
request or response body remains unfinished. Complete request admission before
expiry starts fresh activity; control frames do not. Healthy long streaming
responses remain supported. Hyper also sends keepalive PINGs after **30 seconds**
of receive inactivity with a **10-second** acknowledgement timeout.

First-header and HTTP/2 idle expiry close the transport immediately, without a
drain task. Ordinary connection close allows shutdown and read-drain to share a
**30-second total** budget, with a **5-second** read-idle bound inside it. The
connection admission slot remains held until the actual transport is released,
including normal draining. These fixed policies add no configuration keys and do
not govern plugin-framed upgrades or datagrams.

**Active output stall:** the native listener bounds every write. Each batch of
output for a connection has one absolute deadline of
`limits.upstream_request_timeout_secs`; partial progress does not extend it. A
peer that stops reading, or reads one byte at a time, loses the connection when
the deadline passes: the transport is dropped directly (no protocol shutdown a
stalled peer could block) and its connection slot is released. A drain close by
core is bounded by the shorter of that deadline and the drain grace.

### Held member notification streams

`limits.plane_watch_lines` caps held notification channels per plane instance on one node
(default 256, maximum 4096). `limits.watch_memory_bytes` caps their shared read and HTTP
body buffering per node (default 16777216 bytes). These accounts are separate from calls:
a notification stream takes no member concurrency permit and spends no caller unit's buffer
allowance. Participant-only HTTP channels keep their original accounting. When the first hold
joins one, core reserves its complete live read storage in the watch account before releasing
the old charge. Failure refuses only the hold. Successful promotion stays until that generation
and its outstanding frames retire, even after the last hold leaves; a later hold does not charge
those bytes again. This retains watch capacity while participants keep that generation alive.
Setting either limit to zero prevents new holds that require that capacity.

A registration may set `max_watch_lines` (default the smaller of `max_concurrent` and 8,
or 8 when concurrency is unbounded) and `max_resource_holds` (default 32). Resource holds
use their own member quota, so resource subscriptions cannot exhaust the list-notification
quota. The plane supplies each resource hold's complete subscription set and shares equal
sets on one line. Each hold accepts messages up to 65536 bytes. A clean stream end reopens
without ending listeners; a failed reopen ends their hold, and repeated failures are paced
and held off for a rolling 60-second window.

Caller-owned notification holds re-present their stored connection grant at most every
`limits.caller_watch_reauth_s` seconds (default 60). This must be a positive representable
duration; the existing one-hour held-session lifetime still applies. A same-node revoke
ends the matching held connection immediately; other nodes observe it at reauthentication.
At most 16 hold generations belong to one verified subject per plane instance on a node.
