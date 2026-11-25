# Upgrade from 1.5.5 to 1.6.0

For the rule every upgrade follows (formats, the window, what is kept, how to go back), see [Upgrading Busbar](upgrading.md).

**On an older version? [Upgrade to 1.5.5](upgrade-to-1.5.5.md) first**, and run it once
so its own data conversions finish.

1.6.0 uses a new plugin ABI and Store-backed administrative configuration. Configuration
migration runs on the first boot; there is no `--migrate-config` or `--migrate-overlay`
command. Core migrates its own configuration and records. Each Store implementation owns its
database schema and data migration during initialization; core does not convert a backend's
physical schema. Keep the original files and a complete Store backup until you have verified
the upgrade.

## Before you start

- Leaving 1.4.x or older? Upgrade to 1.5.5 first ([Upgrade to 1.5.5](upgrade-to-1.5.5.md)), then start
  1.6.0 on the result. A pre-1.5 config started directly on 1.6.0 is refused with an error that names
  that path.
- Get 1.6.0 builds of every external kind implementation you use: stores, authentication,
  secret sources, hooks, exports, planes and transports. A native library built for 1.5.5
  cannot be reused. Third-party authors must rebuild against the
  [1.6.0 SDK](plugin-sdk-migration-1.6.md).
- Keep the deployment's signing-key material and secret sources available. Do not generate a
  replacement signing key as an upgrade step. If an identity provider changes principal
  format, follow [principal transition](operations/principal-transition.md).
- Check provider credential references. A credential that cannot resolve refuses startup;
  for an upstream that needs no credential, use `api_key: none`. Runtime service-account
  credentials must resolve to JSON; if the JSON is in a file, use an explicit
  `api_key: { file: /absolute/key.json }` reference. Do not rely on a resolved string being
  opened again as a filename.
- Review [transport security](#transport-security) and [environment inputs](#environment-inputs).
  Preserve the working directory and mounts needed by the old deployment's relative paths.
- Make the configuration directory writable for the first boot. Migration replaces files by
  rename and keeps backups beside them. A read-only ConfigMap or a single-file mount cannot
  support that operation: migrate with the directory mounted writable, then restore the
  intended read-only mounting arrangement.

## Upgrade

1. Stop **every** 1.5.5 process that can access this deployment's Store or configuration
   directory. Do not run a mixed-version rolling upgrade. Startup probes can detect a live
   writer; they are not a substitute for stopping the old deployment.
2. Back up the complete Store and configuration directory, including the old file overlay,
   providers catalog and any credential files. Retain the old launch environment for rollback.
   Take the whole set in the documented order, with the Store backup and the exported audit
   stream taken at the same point in time: see
   [backup set and order](operations.md#backup-set-and-order).
3. Install the intended 1.6.0 executable and compatible external artifacts. Where native
   bootstrap, check or migration code requires authorization, put the selected archive's
   complete SHA-256 in the operator base `plugins.fetch` entry. A downloaded release index
   does not authorize execution; see [plugin security](plugins.md#how-plugins-are-secured).
4. Start 1.6.0 with the deployment's config path, secret sources and working directory.
   Do not add `--config-only` to bypass an old overlay that still needs folding.
   For an unstamped config, do not use `--providers`: set `providers_file:` in the document.
5. Read the migration reports and refusals. The first boot plans configuration changes,
   initializes the configured instances (each brings its own supported settings and data to
   its current format), migrates core-owned records through the opened Store, writes the
   accepted configuration and re-executes the executable onto the stamped files. It does not
   serve application traffic before that handoff completes.
6. Check readiness, sign-in and administrative access, normal requests and failover,
   Store recovery, export delivery and usage figures. Review every migration warning,
   particularly the wildcard role bindings described below. Remove retired launch variables
   once their intended settings are represented in configuration.

Use the installed executable with the deployment's actual paths and environment:

```sh
busbar --config /deployment/config.yaml --validate
busbar --config /deployment/config.yaml
```

Validation checks configuration and plugin preflight; it does not prove backend reachability
or serving readiness. After startup, check `GET /readyz` on the configured listener and verify
the application flows above. `GET /livez` reports liveness; `GET /healthz` is observational.
Listener TLS and mTLS still apply. See [health and readiness](operations.md#health--readiness).

The original config is retained as `<config>.1.5.5`; the accepted config is stamped
`config_version: 1`. A matching stamp skips the one-shot file migration. A format newer than
the executable supports is refused. The config stamp does not skip a Store's own initialization
or data-version checks. Do not add a stamp yourself to bypass migration.

**A startup refusal does not mean the Store is unchanged.** Planning refusals happen before
instances open, but a later failure can follow a Store data conversion or an overlay guard
write. Fix the reported prerequisite and retry 1.6.0. Do not restart 1.5.5 against that Store.
If a backup or generated catalog already exists with different bytes, preserve it and
investigate the conflict; do not overwrite it to force the upgrade through.

### Shared datasets with a changing core record format

Core record format 2 adds UTC accrual days to new budget measurements. The 1→2 step
advances the dataset manifest and preserves existing ledger and recovery records byte for
byte. Historical budget aggregates retain their recorded time precision. A binary that
writes format 1 refuses to open a dataset once conversion to format 2 begins.

The maintenance procedure for a core record-format change requires a full stop, including
readers. A configuration stamp and a plugin's physical database migration are separate from core record-format admission.

- Inventory all dataset users and credentials, including read-only nodes, export, replay,
  repair and bootstrap jobs. Withdraw traffic and new administrative writes, and settle
  outstanding durable work through its supported recovery path before stopping the old cohort.
  Process exit alone does not establish that work settled.
- Stop every reader and producer. Disable old-cohort restarts, autoscaling and automatic
  rollback for the maintenance window. Writer fencing does not stop stale reads or cached
  responses from an old process.
- Select one final-target executable and compatible artifact/converter cohort. Retain their
  digests, the allowed migration contenders and evidence of dataset access exclusion. Only
  that cohort may start during conversion; exclude intermediate-target binaries even during
  a multi-step upgrade. The Store manifest does not authenticate the intended ultimate target.
- Keep traffic withdrawn through conversion and recovery. After a terminal refusal, disable
  automatic restart, preserve the evidence and resolve the reported cause. Resume only with
  the supported target cohort; never clear a migration cursor or tail, reduce a writer epoch,
  or point an old executable at partially converted records.
- Release traffic only after final/current format admission with no migration cursor and
  ordinary boot readiness. To roll back instead, restore the complete pre-upgrade snapshot
  as described below.

These are operator preconditions. A quiet writer list, socket probe or successful build cannot
prove them.

## Rolling back

Stop every 1.6.0 process. Restore the complete pre-upgrade Store backup and configuration
snapshot together, including the providers catalog, credential files, overlay and old launch
settings. Then start 1.5.5. Changes made after the upgrade are not carried back; this
includes key revocations and trust demotions made under 1.6.0, which must be re-applied (see
[backup set and order](operations.md#backup-set-and-order) and
[restoring from a backup](operations.md#restoring-from-a-backup-what-it-undoes-and-what-to-do-next)).

Restoring only `config.yaml.1.5.5` does **not** undo Store migrations. Restore the old overlay
path too: the upgrader may have replaced it with a directory containing `busbar-1.6-folded`.
An interrupted fold can leave the original bytes at `<overlay>.busbar-folding`; a completed
fold keeps them at `<overlay>.1.5.5`. Preserve these recovery files until rollback is complete.
To restore the overlay path by hand, writing `<o>` for the overlay path: move `<o>.busbar-folding` back to `<o>` if it exists, else move `<o>.1.5.5` back.
A rollback that moves only `<o>.1.5.5` back loses the overlay a crash left at `<o>.busbar-folding`.
If both an ordinary overlay file and a folding copy exist, stop all writers and reconcile
which snapshot to restore before booting 1.5.5. Prefer restoring the complete backup rather
than reconstructing the deployment from individual recovery files.

A node refuses an amendment record whose class it does not know: the record, and everything
that links after it, is set aside and named in the restart findings as
[BUSBAR-2059](errors/1.6/BUSBAR-2059.md). In a rolling upgrade within 1.6 that is a record a
newer release wrote, and upgrading the node clears it; when every node runs the same release,
treat it as tampering.

Fleet cap records are new in 1.6.0: 1.5.5 writes none and reads none. 1.6.0 keeps each unit's
granted count in the record under the unit's name. A fleet cap record that a development build of
1.6.0 wrote before this release (its first count sits with no unit name) is not read: its bucket is
refused until its window rolls, reported once per bucket and window as
[BUSBAR-8032](errors/1.6/BUSBAR-8032.md), and the next window starts a new record. A lifetime
(`total`) window never rolls, so a store holding any fleet cap record from a development build is
refused at boot as [BUSBAR-9029](errors/1.6/BUSBAR-9029.md).

## Configuration and persistence

### The old overlay moves into the Store

1.5.5's file overlay held administrative changes. On the upgrade boot, its effective contents
are folded into `config.yaml`; subsequent administrative changes use the configured Store.
`config.overlay` is retired; `config.locked` remains the switch for an immutable deployment.
See [overlay migration](migration-overlay-1.6.md).

The upgrade selects the old overlay as 1.5.5 did: `config.overlay.file`, otherwise
`BUSBAR_CONFIG_OVERLAY` when no selector was supplied, otherwise `busbar-overlay.json` beside
the config. A locked config has no overlay. A file that 1.5.5 could not write was not read by
that version and is not folded. Read the report naming the selected absolute path and whether
it was folded, absent or not writable. An unexpected absence needs investigation before you
accept the upgrade.

Groups, hooks, global hook attachments, supported named definitions, root overrides and
removals are folded. Conflicting definitions, invalid old shapes and unsupported default-hook
ordering refuse the upgrade rather than guessing. Old plugin rollback pins are dropped because
1.6.0 cannot load their 1.5.x artifacts. The original overlay is retained byte for byte and its
path is guarded with the marker directory described under rollback. Keep that guard while an
old executable could still be launched against the directory.

An unknown **top-level** key in an otherwise valid 1.5.5 overlay is dropped with a report naming
the key, matching the old reader's behavior. This does not relax validation of recognized fields,
current YAML or plugin settings. Invalid overlay JSON and unsupported overlay versions refuse
the upgrade; review the report and retained original before accepting the fold.

1.6.0 checks the overlay only on this one upgrade boot. A stamped boot does not read that old overlay file or its environment selector. The CLI option
`--safe-mode` and `--ignore-overlay` are removed; each returns a usage error naming `--config-only`. After migration, `--config-only` boots
from the base configuration alone and leaves the **Store** overlay untouched; boot without it
to apply the stored configuration again.

### A store-less 1.5.5 configuration gets the Store it ran on

Configuration is literal: a 1.6.0 configuration with no `store:` block has no Store, boots, and
refuses by name each feature that keeps records past the process (see
[`store`](configuration.md#store)). A 1.5.5 configuration with no block ran on the Store built
into 1.5.5, so the upgrade writes that Store into it, with its report line. When upgrading a store-less 1.5.5 config, migration names the build's single linked ephemeral
Store. A standard build with that implementation produces `store: { module: memory }`.
A build with no such implementation, or several, refuses and asks you to name one.
An ephemeral Store loses its state on restart; the migration does not make it durable.

The local `.wal` segments and quarantine files are retired as persistence inputs.
Persistence belongs to the configured Store. Do not use a host journal directory as your
backup or recovery procedure.

### Environment inputs

A 1.5.5 launcher still starts. Boot and `--validate` say one `BUSBAR-3029` line for each retired
variable in the table that is set, before configuration migration or validation, never echoing its
value, and go on as the table says. Move the values into configuration and remove the variables
from the launcher when convenient. An empty `BUSBAR_PROVIDERS` counts as unset.

| Retired variable | What 1.6 does with it | Current configuration |
|---|---|---|
| `BUSBAR_PROVIDERS` | read as the catalog path, as 1.5.5 did, unless `--providers` names one | `providers_file:` or `--providers` |
| `BUSBAR_WORKER_THREADS` | chooses the data worker count, as 1.5.5 did: it wins over the key | `advanced.worker_threads` |
| `TOKIO_WORKER_THREADS` | chooses the data worker count when the key is unset, as 1.5.5 did | `advanced.worker_threads` |
| `BUSBAR_UPSTREAM_HTTP1_ONLY` | applied over the key, as 1.5.5 did (`0` or empty off) | `outbound.http1_only` |
| `BUSBAR_UPSTREAM_H2_PRIOR_KNOWLEDGE` | applied over the key, as 1.5.5 did (`0` or empty off) | `outbound.h2_prior_knowledge` |

The data worker count is chosen as in 1.5.5: `BUSBAR_WORKER_THREADS`, then `advanced.worker_threads`
(1 or more; at most 128 run, as in 1.5.5), then `TOKIO_WORKER_THREADS`; a variable that is not a positive integer is said once
and the next source decides. With none of them, 1.6.0 runs one data worker per CPU core the process
may use (its CPU affinity and container CPU limit).

`BUSBAR_CONFIG_OVERLAY` is read only on the one-time upgrade boot, to select the old overlay file
(see [the old overlay moves into the Store](#the-old-overlay-moves-into-the-store)); it has no
serving equivalent and no `BUSBAR-3029` line.

The 1.6.0 container no longer sets `BUSBAR_PROVIDERS`. Put `providers.yaml` beside the selected
config or name it with `providers_file:`. `BUSBAR_CONFIG` and `-c`/`--config` still select the
config; explicit `{ env: NAME }` secret references still resolve environment values.
`RUST_LOG` is no longer read: set the console log filter with `log:` in config.yaml (reloadable)
or `--log <filter>` for one run; a set `RUST_LOG` is named once at start as ignored, and the
upgrade report says the same. `BUSBAR_DATA_DIR` is still
used for registry data; it does not restore the retired journal.

### A configuration with no `auth:` block

1.5.5 booted a configuration with no `auth:` block (or an empty one) as an open relay: every
caller that could reach the listener used the configured provider credentials, with only a
banner. 1.6.0 never boots an open relay by omission: a configuration written for 1.6.0 with no
`auth:` block is refused (BUSBAR-8014).

A 1.5.5 configuration is migrated, never refused. 1.5.5 ran an empty data chain as an open relay
however it was written: no `auth:` block, an `auth:` block with no `chain:` (for example one that
states only `admin_auth`), a bare `auth.chain:`, or `auth.chain: []`. For each, the one-time
upgrade writes the explicit spelling of what 1.5.5 served, `auth.chain: [anonymous]` (the rest of
the `auth:` block is kept as written) with
`auth.role_bindings.anonymous."*": { allowed_pools: ["*"] }` (every pool, the 1.5.5 reach), and
reports one BUSBAR-8014 line saying so. The upgraded node still serves callers that present no
credential. To close it, narrow the binding, or configure a chain
(`auth: { chain: [keys] }` with virtual keys minted through the admin API).

In a configuration written for 1.6.0, an empty chain (`auth: { chain: [] }`) is refused at boot. `auth: { chain: [anonymous] }` with a
scoped `auth.role_bindings.anonymous` is the one explicit open acknowledgement. It is bannered on
stderr and logged at ERROR at every boot, and audited as `open_relay` in the `node.boot` event.
The tools plane refuses to boot behind it.

### Grants and hooks

The migrator adds `auth.role_bindings.<provider>."*": { allowed_pools: ["*"] }` for non-key
providers in `auth.chain` that lack that binding. This explicitly preserves access 1.5.5 admitted
without a grant and prints a warning. Review and narrow it: the binding grants every pool without
a group or budget (a binding that names no `allowed_*` reaches nothing). Keep any deliberately configured per-role restrictions.

Key access is deny by default in 1.6.0: a key or binding reaches only the kinds it is granted, and one
that states no `allowed_*` reaches nothing. 1.5.5 had only the model plane, so the upgrade keeps every
role binding's `allowed_pools` exactly as written, and writes `allowed_pools: ["*"]` (the same reach as
1.5.5) on each binding that had none, in one report line naming them. A stored 1.5.5 key keeps its
`allowed_pools`; one with none still reaches every pool. Nothing else is granted: a plane installed
later is reachable by no migrated key or binding until you grant it. See the grant rule in
[configuration](configuration.md#authrole_bindings-provider-scoped-role-policy).

A 1.5.5 pool named like a key the model plane now reads in its `pools:` block (for example
`discovery` or `webhooks`) is renamed by the upgrade (`discovery_pool`; `discovery_pool_2` when that is
taken), never refused. The same upgrade rewrites every stored key and role binding that granted the
old name to grant the new one, so each reaches exactly the pool it reached in 1.5.5. A grant that
already named the new name, which was no 1.5.5 pool and reached nothing, is removed rather than handed
the renamed pool. Callers, hooks and `fallback_pool` entries that name the old pool must be updated by
hand; the upgrade report names each renamed pool.

Hook definitions use `module:` and `phase: [...]`. Old overlay hooks are converted from
`plugin:` and `at:` during folding. For authored configuration or API requests, use the current
spellings; for example, `at: response` becomes `phase: [response]`. Read `fires_at` for effective
stages. An omitted phase list selects the four core phases, not every future phase.

Cloud-metadata exceptions `security.allow_metadata_hosts`, `security.allow_all_metadata` and
`providers.<name>.allow_metadata_hosts` are removed with one warning (BUSBAR-3411) that names every
removed path and never an entry value; the same key in a providers catalog entry is removed with
its own BUSBAR-3411 line. An audit record
of the removed paths is written once the upgrade completes. No configuration admits
cloud-metadata destinations. `security.blocked_metadata_hosts` still extends the denylist;
entries that name no usable host are removed and reported.

The LLM provider keys `max_output_key`, `anthropic_adaptive_thinking`, `native_structured_output` and
`model_capabilities` (on a providers catalog entry, a `providers.<name>` deployment entry, and inside
an entry) need no edit. 1.5.5 typed them in the core provider grammar; 1.6.0 has the llm plane own
them. Core keeps them verbatim in the entry's options and hands them, unchanged and in order, to the
plane whose schema declares them, which validates the values as 1.5.5 did. The upgrade leaves them
where they are; a plane that does not declare a key refuses it at boot.

### Recoverable credentials and literal secrets

A Store containing recoverable 1.5.5 credentials, such as SigV4 secret keys, requires a resolved
`auth.signing_key` before conversion. 1.6.0 seals those credentials under a key derived from
that signing key. Preserve the existing key and use the same key on every node sharing the
Store. If none is configured, follow the startup refusal to create a protected key file and
reference it with `auth.signing_key: { file: /absolute/signing.key }`, then retry 1.6.0. Keep
the key with the deployment's protected backups; replacing it prevents recovery of credentials
sealed under the previous key.

### Conversion and canonical settings

An unstamped configuration selects an explicit conversion boot. Each configured instance must
return its settled current settings; core validates and combines those answers before writing
the configuration. Temporary conversion planes are not published for serving. After core-record
processing and successful configuration write-back, the process closes its temporary owners and
re-executes onto the stamped files.

A stamped configuration selects canonical opens. This is not a second opportunity to fold an
old overlay or invent historical core settings. Supported settings normalization is validated
before guarded write-back; if that write fails, the authored file is retained and a warning is
logged. A stamp does not bypass Store format admission or plugin initialization.

A settled answer is never allowed to carry a secret's value into the configuration file. Outside
the positions an instance's plugin declares secret, no setting may hold a value resolved for that
instance (or a base64, hex or percent encoding of it) unless you wrote that same text there. A
plugin that hands one back is refused as a configuration error naming the instance and the
setting, never the value, and nothing is written. Settled changes that carry no resolved secret
are written as before.

The conversion boot passes each instance's settled settings to the writer. A literal secret an
instance lifts out of its settings is written to a `0600` `.secret` file in a directory beside config.yaml and
replaced by a reference to it. Only what an instance lifts is externalized: review the converted
settings, the new files and their references, and preserve the original secret sources until the
converted deployment is verified.

### Transport security

Outbound connections require verified TLS unless the instance has an explicit, reasoned
exception. Loopback addresses and Unix sockets do not imply an exception. The upgrader does not
invent consent to plaintext or unverified TLS. Prefer enabling TLS and installing the required
trust anchor or pin. If an exception is intentional, add the applicable instance setting:

```yaml
insecure_transport: { accept: plaintext, reason: "<deployment-specific justification>" }
```

For encrypted transport with deliberately unverified certificates, the acceptance value is
`unverified_tls`. Follow the implementation's refusal and schema for where to place the setting.

One case is carried, because 1.5.5 did it with no setting: a deployed provider whose effective
`base_url` (your `providers.<name>.base_url`, else the catalog entry 1.5.5 read) is `http://`, such
as a local Ollama or vLLM. The upgrade writes
`insecure_transport: { accept: plaintext, reason: "1.5.5 sent to its http:// providers in plaintext, carried by the 1.6.0 upgrade" }`
on the block of each plane that dials it, prints one BUSBAR-3162 warning per provider, and the boot
that completes the write records one `migrate.insecure_transport_accepted` audit row per provider
with resource `plane:<plane>:provider:<name>:accept=plaintext`. The acceptance covers every
plaintext dial of that plane: serve the provider over `https://` and remove it when you can. Nothing
is written for an `https://` provider, into a providers catalog, or where you already wrote the
plane's `insecure_transport`. A provider sent a credential (an `api_key` other than `none`) at a
host that is not loopback is not carried: 1.6.0 never sends a credential in clear off loopback
(such a dial is refused, BUSBAR-5051), so the upgrade reports it (BUSBAR-3160) with the two fixes, `https://` or
`api_key: none`. A plaintext provider that no installed plane declares it dials is also reported
(BUSBAR-3160) with nothing written. A provider whose token endpoint (`token_url`) is `http://` on loopback gets
the same carried acceptance on its own outbound binding (one BUSBAR-3162 line); a plaintext
`token_url` on any other host is reported (BUSBAR-3160) and nothing is written.
Add any acceptance of your own after stopping 1.5.5, which does not understand the field. Store DSN details and
implementation-specific error codes belong to the selected kind's own documentation; do not
assume a code emitted by one implementation applies to another.

### Listeners without TLS

1.5.5 served the data listener (`listen`) and the admin listener (`admin_listen`) in plaintext
whenever `tls:` / `admin_tls:` was absent, with no acceptance and no audit. 1.6.0 judges each
listener on the address it binds:

- **Bound only to loopback** (`127.0.0.0/8`, `[::1]`, an IPv4-mapped loopback): it serves this host
  alone, so it boots without TLS and without an acceptance, and the boot logs one warning line for
  it. The default admin listener (`127.0.0.1:8081`) is one: nothing changes for it.
- **Any other address** (`0.0.0.0`, `[::]`, a private or link-local address, or a host name,
  `localhost` included, which is never judged loopback by its spelling): refused without TLS
  (BUSBAR-3172) unless its plaintext is accepted explicitly, with a reason.

**The upgrade writes that acceptance for you** for each listener 1.5.5 served to the network without
TLS (the default `listen`, `0.0.0.0:8080`, is one), so a migrated deployment keeps serving as it did:

```yaml
listen_insecure_transport:
  accept:
  - plaintext
  reason: served without TLS by 1.5.5, carried by the 1.6.0 upgrade
```

Each one is reported as a BUSBAR-3172 warning in the upgrade's log, and the boot that writes
config.yaml records one `migrate.insecure_transport_accepted` audit row per listener, with resource
`listener:<setting>:accept=plaintext`. Nothing is written for a listener with TLS (a 1.5.5 overlay
`tls` folded by the upgrade included), one whose acceptance you wrote, or one bound only to
loopback. The acceptance the upgrade writes keeps 1.5.5's exposure: replace it with TLS, or bind
the listener to loopback, and remove the key. To accept the plaintext deliberately in your own
words, replace the reason:

```yaml
listen_insecure_transport: { accept: [plaintext], reason: "<deployment-specific justification>" }
admin_listen_insecure_transport: { accept: [plaintext], reason: "<deployment-specific justification>" }
```

The upgrade writes this acceptance, with a reason, for each listener 1.5.5 served on the network
without TLS. The rules for the acceptance (its reason, where it may be written, the boot banner and
audit row) are in [Configuration: listeners without TLS](configuration.md#listeners-without-tls).
An acceptance never implies admin mTLS: a network-exposed `admin_listen` without
`admin_tls.client_ca` still refuses unless `admin_require_mtls: false` is set.

## HTTP endpoints and spend refusals

Configure clients to call a declared endpoint, including any explicitly configured prefix.
1.6.0 does not infer an inference endpoint from an arbitrary path suffix or an Anthropic
header. For example, `/v1/chat/completions` is declared; `/x/v1/chat/completions` returns 404
when `/x` is not configured. Unknown paths return the ordinary audited 404 without an
upstream request. Deliberately declared named-pool and provider/model paths remain routes;
their path parameters do not establish a general catch-all. A missing model or price on a
declared route remains a separate request error.

When an operator-configured monetary spend cap is exhausted, the models plane uses the caller's
native error contract:

| Caller API | HTTP status | Error body |
|---|---:|---|
| Anthropic Messages | 400 | `invalid_request_error` |
| OpenAI Chat Completions | 429 | `insufficient_quota` |
| OpenAI Responses | 429 | `insufficient_quota` |
| Gemini | 429 | `RESOURCE_EXHAUSTED` |
| Cohere | 402 | Native message envelope |
| Bedrock Runtime | 400 | `ServiceQuotaExceededException` |

Anthropic's spend-cap status changes from 429 to 400 and Cohere's from 429 to 402. The
Anthropic error type is `invalid_request_error`; a local operator cap is distinct from an
upstream payment failure. These are caller API conventions: HTTP itself reserves 402 for
future use and does not require it for every monetary limit.

Request/token/concurrency quota limits remain 429. For a spend refusal, review the configured
limit and its reset period before retrying. Busbar supplies `Retry-After` only when the
policy provides a known wait; a 429 alone does not promise that a short retry will succeed.
Refusals retain the normal audit and no-upstream-call behavior. This change adds no proprietary
client fields exposing internal policy identifiers.

## Administrative clients

Paths below are relative to `/api/v1/admin`, unless written in full. Use the running
`GET /api/v1/admin/openapi.json` and kind discovery to inspect the operations available in your
build. Update clients before accepting the upgrade.

| Removed path | Replacement |
|---|---|
| `/models`, `/providers` | `/kinds/core/instances/routing`, including its config and advertised views |
| `/pools`, `/pools/{name}` | The same routing instance's config and pool views |
| `/export`, `/export/{name}` | `/kinds/export/instances[/{name}]` |
| `/identity-providers`, `/identity-providers/{name}` | `/kinds/auth/instances[/{name}]` |
| Plane-specific `/tools…` and `/agents…` admin paths | The selected plane kind instance's advertised operations under `/kinds/{kind}/instances/{id}/ops/…` |
| `POST /signing-key/rotate` (it reported the key id and changed nothing) | None. Rotating the signing key is an operator action: replace `auth.signing_key`, restart every node in lockstep, and re-mint every key |

Send the admin credential as `Authorization: Bearer <token>`, the only admin scheme in 1.6.0; the
`x-admin-token` header is removed. An old client still using it gets `401` with a message naming
the fix; what is logged, audited and forwarded is in [Admin API: authentication](admin-api.md#authentication--scopes).

Start with `GET /kinds`, then `GET /kinds/{kind}/instances`, then the instance and its advertised
views and operations. Do not infer a kind name or operation from an artifact filename.
For configuration changes formerly made through removed exporter or identity-provider writes,
use `PUT /config/settings` and `POST /config/apply` with the appropriate configuration section.

Remove `persist` from settings and `document_patch` requests: it is rejected with 400. Accepted
changes use the Store; locked deployments refuse configuration mutations.

Config ETags are quoted `"<deployment_id>.<config_generation>"`, rather than a bare config
version. Treat them as opaque and return them verbatim in `If-Match`. A stale precondition
returns 409 `version_conflict` with `retryable: false`: re-read the resource, review the new
state and decide whether to submit a new mutation. Do not automatically replay the old write.

Errors have a top-level diagnostic `code` and an `error` object containing `code`, `reason`,
`message`, `request_id`, `retryable` and `details`. Clients reading `error.code` and
`error.message` can continue to do so. Core diagnostic codes use `BUSBAR-NNNN`; implementation
codes use `BUSBAR-<implementation>-NNNN`. Update log matching to accept the diagnostic prefix.

The engine always mints `X-Request-Id`, whatever the client sends. A valid
client id (1 to 128 of `[A-Za-z0-9._:-]`) comes back in `X-Client-Request-Id` and is kept on the
audit rows as `client_request_id`. Join on that, or on `trace_id` when you send a W3C `traceparent`.

`POST /restart` answers `{restarting, note}`; `supervisor_detected` is removed. `POST /adjust` answers carry the outcome in the body (`effect`, `receipt_durable`); the `x-busbar-adjust-effect` and `x-busbar-receipt-durable` response headers are removed.

Instance names must be unique across configuration sections and must not collide with core
instance IDs. Resolve a reported collision and update clients that select by instance name.

`GET /info` is this node's identity only. Its removed members and their replacements:

| Removed `/info` member | Replacement |
|---|---|
| `nodes[]` | The `core/process` view `nodes` (`/kinds/core/instances/process/views/nodes`), times in `*_ms` |
| `build` (`auth_modules`, `hook_plugins`, `weighted_floor`) | `/plugins` and `/kinds` show what is installed and running |
| `topology` | `/kinds` (`instance_count`) and the `core/routing` instance |
| `process_boot_nonce` | `incarnation` (same value) |
| `started_at`, `uptime_seconds` | `started_at_ms` |
| `config_version` | `config_generation` |
| `config_persistence` | The `core/durability` instance's `state.store.persistence` (`/kinds/core/instances/durability`) |
| `kinds_revision` | The `/kinds` ETag |
| `overlay_ignored` | A `warnings[]` entry with `code: "overlay_ignored"` |

`/info` gains `crypto` (`{validated_mode, validation}`). The crypto backend's name and module version,
which `/healthz` showed as `crypto_module`, are the `core/process` instance's `state.crypto`
(`{backend, module, api, validated_mode, validation}`, `/kinds/core/instances/process`).

### Operator credential

The operator (admin) credential is the SHA-256 of the admin token, on its `identity-providers`
definition:

```yaml
identity-providers:
  admin-tokens: { module: admin-tokens, settings: { sha256: "<64 lower-case hex>" } }
auth:
  admin_auth: [admin-tokens]
```

The first 1.6.0 boot writes this digest in place of a 1.5.5 `token:` reference. A `token:` written
on the definition in 1.6.0 is refused with the same replacement. `admin_auth: []` is refused at
boot; delete it and give the operator credential its settings as above (the boot refusal shows how
to compute the digest, for example `printf %s "$TOKEN" | openssl dgst -sha256 -r | cut -d' ' -f1`).

## Usage and rate cards

A 1.6.0 rate card entry prices every unit under `units: {<unit>: <rate>}` and has no other key:
the four 1.5.5 per-token fields are not read, and an entry that still carries one is refused at
boot, on reload and on every apply, naming the field and this upgrade. The first 1.6.0 boot
converts a 1.5.5 card once, moving it into the llm plane's `pools.rate_card`, each field to the
unit the plane declares for it, at the same figure:

- `rate_card.<lane>.input_utok` -> `rate_card.<lane>.units.input`
- `rate_card.<lane>.output_utok` -> `rate_card.<lane>.units.output`
- `rate_card.<lane>.cache_read_utok` -> `rate_card.<lane>.units.cache_read`
- `rate_card.<lane>.cache_write_utok` -> `rate_card.<lane>.units.cache_write`

Review prices explicitly. The same traffic bills the same amount after the upgrade, by the
1.5.5 protocol of each lane (the `protocol` of the lane's provider, in config.yaml or the providers
catalog). 1.5.5 billed some tokens in a different tier depending on the protocol, and 1.6.0 counts
each class on its own, so the upgrade converts each field by what 1.5.5 billed on that protocol:

- A cache write on `anthropic` and `bedrock` was its own count, billed at `cache_write_utok`: an
  omitted or `0` write rate stays `0` (1.5.5 billed those writes nothing).
- A cache write on `openai` (Chat) and `responses` was billed inside the input: the write rate,
  and the TTL units `cache_write_30m` and `cache_write_12h`, take the lane's `input_utok`. A
  `cache_write_utok` you stated on such a lane was never applied by 1.5.5; it also converts to the
  input rate, and the upgrade prints a WARNING with the figure and the 1.6.0 line
  (`pools.rate_card.<lane>.units.cache_write: "<figure>"`) that applies it, if you want it.
- A cached read on `cohere` was billed inside the input (1.5.5 read no cached count): the cache
  read rate takes the lane's `input_utok` the same way.
- Every other omitted field is written at `0`, as 1.5.5 billed it.

Each converted lane is listed in the upgrade report with every field before and after. A lane
whose protocol cannot be read, or whose protocol the llm plane names no conversion for, refuses
the upgrade naming the lane and writes nothing: give its provider a `protocol`, or remove the lane
from the 1.5.5 card and price it under `pools.rate_card.<lane>.units` after the upgrade. The
upgrade adds newly declared billable units at zero where 1.5.5 billed nothing. A 1.5.5
rate finer than one nano-unit (more than three decimal places of micro-units, such as `0.0005`)
is never rounded: the upgrade refuses, naming the lane and field, and writes nothing until you
correct the rate.

The rate cards the upgrade converts are the ones 1.5.5 kept: `rate_card:` in config.yaml and the
`root.rate_card` that admin-API changes wrote to the 1.5.5 overlay file, which the upgrade folds
into config.yaml first. A 1.5.5 Store holds no rate card or rate history, so there is no Store
data to convert. A Store or configuration written by one of the 1.6.0 pre-release builds is not a
supported upgrade source: its rate cards and rate history are not converted. Start from the 1.5.5
deployment, or rewrite the card in the `units:` form by hand on a fresh Store.

Rate-card changes price subsequent usage; they do not reprice booked usage. Corrections use
`POST /api/v1/admin/ledger/amend-rate-history`. The ledger exposes totals, checkpoints,
reconciliation and migration reads under `/api/v1/admin/ledger/`, and
`GET /api/v1/admin/ledger/rate-history` reads the dated card history back, one row per entry,
as the store holds it. Prices are abstract cost
units; do not add a currency field. See [the admin API](admin-api.md).

Card history follows the Store's durability. An ephemeral Store loses it on restart. Do not
rely on the retired host journal for rate-card recovery.

## Store data upgrade

Each Store upgrades a 1.5.5 dataset into the current format on the first 1.6.0 boot and
preserves its core records. An interrupted upgrade resumes when you start 1.6.0 again. A Store
refuses a live 1.5.5 writer and data newer than the running binary. Restoring the pre-upgrade
backup returns the deployment to 1.5.5 (see [rolling back](#rolling-back)).

A retired launch variable is either carried into the configuration with the same behavior or
refused with an explanation; worker count and upstream protocol never change silently.

## Telemetry queries

The OTLP export implementation prefixes bare span and span-event attribute names with
`busbar.`: for example `pool` becomes `busbar.pool`, `request_id` becomes `busbar.request_id`,
and `target` becomes `busbar.target`. Keys already containing a dot, such as `service.name`
and `http.request.method`, remain unchanged. Update collector transforms, dashboards, alerts
and saved queries that select the old bare names. When both spellings occur in one record,
the bare field is preserved under `busbar.original.<hex>` (with `.original` suffixes as needed
for uniqueness), where `<hex>` encodes the original field name's UTF-8 bytes.

The old top-level `metrics:` configuration was already retired in 1.5.3; use an `export:`
instance. If it remains in your files, complete the older-version upgrade before this procedure.

### `/metrics` moves to the admin listener

In 1.5.5, `GET /metrics` and `GET /metrics/hooks` were served on the **data** listener (`listen`,
default `:8080`) once a `module: prometheus` export instance was configured, and a scrape
authenticated with a virtual key (open under `chain: []`). In 1.6.0 only the **admin** listener
(`admin_listen`, default `127.0.0.1:8081`) serves them, behind the admin chain (`admin_auth:`;
read-only scope is enough), and they no longer depend on an export instance
(`telemetry.enabled`, default `true`, governs them). The data listener does not mount either path,
so a 1.5.5 scrape of `:8080/metrics` gets `404` after the upgrade. The upgrade changes no scrape
configuration for you. Before you upgrade:

- Point every Prometheus scrape job, agent or sidecar at the admin listener's address and port.
  If the scraper runs off the host, the admin listener must be reachable from it; a
  network-exposed admin listener needs admin mTLS unless you explicitly waive it
  ([operations](operations.md#health-readiness-and-shutdown)).
- Replace the virtual key the scraper sends with an admin credential that `admin_auth:` accepts.
  A virtual key is refused on the admin listener.
- Update any alert on scrape health (`up == 0`) that the move trips during the cutover.

See [observability → /metrics](observability.md#metrics).

### Renamed metric families

Three 1.5.5 Prometheus families are renamed in 1.6.0. The old names are not emitted, so a
dashboard, recording rule or alert that selects one returns no data after the upgrade and does not
report an error. Rewrite the queries:

| 1.5.5 family | 1.6.0 family | Label change |
|---|---|---|
| `busbar_pool_queued{pool}` | `busbar_member_set_queued{pool}` | None. |
| `busbar_key_tokens_total{key}` | `busbar_key_units_total{key, unit}` | Adds `unit`: one series per unit the key holds a count of, in place of one token total. Sum over `unit` for the 1.5.5 total. |
| `busbar_bucket_tokens{bucket, model, tier}` | `busbar_bucket_units{bucket, model, unit}` | `tier` becomes `unit`; its values are the unit names the lane's plane declares. |

Mint labels on key series are unchanged. The family and label tables are in
[observability](observability.md#metrics-to-watch).

### Log-line changes

Every 1.5.5 boot and shutdown line is still said, in the same order, with lines 1.6 adds between
them, except the following, which changed. Update log searches and alerts that match them:

| 1.5.5 line | 1.6.0 line |
|---|---|
| `busbar starting version="<v>"` | `busbar starting version="<v>" crypto_backend="<backend>" crypto_module="<module>" data_workers=<n>`: the same line, with the crypto backend and module in use and the number of data workers (`BUSBAR_WORKER_THREADS`, `advanced.worker_threads`, `TOKIO_WORKER_THREADS`, in 1.5.5's order, else one per usable core). |
| `pool exhaustion policy pool=<pool> on_exhausted=<policy>` | Not said. A pool's exhaustion policy is the setting written in its plane's section of `config.yaml`. |
| `shutdown signal received; draining in-flight requests` | `shutdown signal received`, followed by one `shutdown drain: phase=<phase> remaining={...}` line per drain phase (`requests`, `settle`, `records`, `money`, `seal`, `journal`, `retire`). |
| `budget shutdown flush completed flushed=<n>` and `metering shutdown flush completed flushed=<n>` | Not said. Spend and metering are flushed in the drain's `money` phase; its `shutdown drain: phase=money` line reports what remains (`budget_flights=`, `metering=`). |

## Retired TLS upgrade flag

`UPGRADE_VERIFY_OFF` is refused in 1.6.0 for every egress class, including operator
infrastructure. Plugins must use the Need API and its core-held
`insecure_transport` policy; a plugin flag cannot disable certificate verification.

### Declared upstream registrations

The core `upstreams:` and `advanced.allow_destinations` keys are removed (a configuration that still carries `advanced.allow_destinations` loads: the key is ignored and one warning line says so). Keep each upstream's `url` or `command`, `tls`, `auth`, `upstream_credentials`, and optional boolean `allow_private` within the registration declared by its plane. Private reach applies to that registration only; it does not bypass metadata, own-listener, or TLS checks. A top-level `upstreams:` key is refused as an unknown field, with guidance to move each entry into the registration that uses it; it is never assigned to a plane by guesswork.

A legacy A2A `client_identity: {cert: ..., key: ...}` is refused without modifying the source config. Combine the certificate chain and private key into one PEM secret and use `tls: {client_identity: {module: file, settings: {path: /run/secrets/client.pem}}}` in the canonical registration. The plane cannot combine opaque references, and neither part is silently discarded.

Direct contract plugins must rebuild against the current 1.6 SDK. The retired host policy
callback has been removed; principal scope decisions use the plane `ENTITLE` intent. Admission
rejects artifacts carrying an earlier common host-table layout fingerprint.

### Removed limits and drain settings

`limits.migration_index_bytes`, `limits.migration_value_bytes`,
`limits.datagram_line_memory_bytes` and `advanced.governance` are not 1.6.0 settings: each is
refused as an unknown key. Released 1.5.5 configurations do not contain them. The shutdown drain
budget is fixed at 20 seconds. `advanced.shutdown.deregister_delay` is not refused: it moved to
`shutdown.deregister_delay` (see [configuration reading](#configuration-reading)).

## Providers

The `providers:` library keeps its 1.5.5 format. No provider name changes, so keys, ledger rows and usage keep
their `provider` value. What the first 1.6.0 boot writes from a 1.5.5 configuration:

| 1.5.5 | 1.6.0 | Written by |
|---|---|---|
| `providers.<p>`: `api_key`, `protocol`, `base_url`, `error_map`, `path`, `path_base`, `auth`, `token_url`, `scope`, `subject`, `health` | The same keys, in the same place, under the same names | Nothing is written |
| Every provider name, shipped or your own | Unchanged | Nothing |
| `providers.<p>.allow_metadata_hosts` | Removed, with one report line (BUSBAR-3411) | The upgrade |
| A provider whose effective `base_url` is `http://` | The plane's `insecure_transport` acceptance, one audit row and one warning. A credentialed provider on a host that is not loopback is reported, not carried: see [transport security](#transport-security) | The upgrade |
| Root `models:` and its `provider:` references | `pools.models`, references unchanged | The upgrade |
| The catalog 1.5.5 read (`BUSBAR_PROVIDERS`, `providers_file`, or beside `config.yaml`) | `providers_file:` names it. Your own file is kept; stray keys are removed and reported | The upgrade |
| A deployment on the shipped catalog | Reads the 1.6.0 shipped file. The other planes' entries are inert until your `providers:` names them | Nothing |
| MCP, A2A, decisions and streaming | Did not exist in 1.5.5: nothing is written | Nothing |

What changed for a catalog file: it states endpoints only. `api_key`, `allow_private` and `insecure_transport`
are refused in it, naming the file, the entry and the key; write them under `providers.<name>` in `config.yaml`.
A reference to an entry never restates `protocol`: the entry owns it, and a reference from another plane's block
is refused. One host that speaks two dialects is two entries. The full key table and the examples are in
[The connection library](configuration.md#the-connection-library-providers).

## Other changes from 1.5.5

These changes were recorded as owner rulings or adopted designs. Each is a difference you can
see after the upgrade. Nothing here is carried back by an alias, a deprecated spelling or a
compatibility flag: 1.6.0 removes a 1.5.5 surface rather than keeping it beside the new one. The
[changelog](../CHANGELOG.md) lists the remaining behavior changes release by release.

### Command line

Core owns the whole command line; no plugin of any kind defines a flag.

- `busbar --stdio` serves the one configured plane line route on the process's own stdin and
  stdout, for a host that runs Busbar as a child process. There is no `--mcp-stdio`. See
  [the MCP stdio entry point](https://github.com/GetBusbar/busbar-plane-tools/blob/main/docs/mcp.md#inbound-busbar---stdio).
- `--migrate-config`, `--migrate-overlay` and `--safe-mode` are gone, as described above.
  `--config-only` replaces `--safe-mode` and `--ignore-overlay`, which are usage errors naming it.

### Listener TLS

A listener without TLS that is not bound only to loopback refuses boot unless the operator sets an
explicit, audited acceptance; a loopback listener boots without one, with a warning. The refusal
names the one-line fix. The data listener's acceptance is `listen_insecure_transport` and the admin
listener's is `admin_listen_insecure_transport`; each is stated with a reason, like the outbound
`insecure_transport` setting under [transport security](#transport-security). The upgrade writes
the acceptance for each listener 1.5.5 served to the network without TLS, with a warning and an
audit row (see [Listeners without TLS](#listeners-without-tls)); 1.5.5's default loopback admin
listener needs nothing.

`issuer:` serves its operator approval pages (`/oauth/device` and `/oauth/consent`) on the admin
listener, never on `listen`, and publishes the admin listener's address for them. In 1.6.0 that
address is derived only from a loopback `admin_listen` (`http(s)://127.0.0.1:8081`, `https` when
`admin_tls` is set): reach it with `ssh -L 8081:127.0.0.1:8081` or `kubectl port-forward`. Any other
`admin_listen` with `issuer:` refuses to start (BUSBAR-3129). An apply or reload that changes
`admin_listen` or `admin_tls` while `issuer:` is written, or while the issuer serves, is refused,
naming the address bound at boot: restart busbar to change it. A written `issuer:` block that
cannot be built (a `signing_key` that does not resolve or is not a P-256 key, an `issuer` other than
`public_url`, or nothing to sign with) refuses boot and the apply, naming the key.

### Authentication, keys and sign-in

- **The admin token becomes a digest on the first boot.** The first 1.6.0 boot replaces the
  1.5.5 admin token (an `identity-providers.<name>.token:` secret reference) with a one-way
  SHA-256 digest in `config.yaml`, written in the reference's place as
  `settings: {sha256: "<64 lower-case hex>"}`; see [operator credential](#operator-credential).
  Core resolves the reference once during the migration; a `token:` on that definition is refused
  in 1.6.0. There is no opt-out and the boot warns. The digest is never logged; the audit label is
  `sha256[<index>]` plus the generation. Keep the plaintext token wherever your clients read it from: Busbar no longer holds it.
- **A reload no longer changes the admin credential.** In 1.5.5 a reload or apply that changed
  the admin token (its `token:` reference, or the secret behind it) took effect at once. In 1.6.0
  the operator credential is bound at process start: a reload that would change, add or remove
  the operator credential is refused and the running credential keeps serving
  ([operator credential](operations.md#governance-and-the-admin-api)). Edit `config.yaml` and restart to change
  it. `POST /api/v1/admin/keys/{id}/rotate` rotates the bearer credential of a minted virtual key.
- **`keys` is still core's.** Busbar mints virtual keys through `POST /api/v1/admin/keys` for an
  authorized administrator or through `POST /auth/token` for an eligible IdP identity.
- **Native auth providers require `browser_login` to be absent.** When preparing the 1.6
  configuration, carry any `client_id` or `client_secret` required by the provider into its
  `settings`, then remove `browser_login`, including empty blocks. The kernel refuses boot or
  reload with the block, even for a plugin that declares `M_LOGIN`. For inbound identity and
  self-serve exchange, use a plugin that verifies IdP bearer tokens and include its provider
  name in `auth.chain`. [Token exchange](token-exchange.md)
- **Operator plugins are first-party only.** `plugins.trust.operator` is reserved; a
  configuration that sets it is refused with a named error.
- **A node with a measured clock skew above 5 seconds refuses virtual-key and stateless-ticket
  admission.** The store's clock is the only expiry authority. 1.5.5 served these requests on
  any skew. A stale measurement does not refuse. Keep node clocks synchronized.
- **An identified principal that earns no grant is refused with `401`.** 1.5.5 admitted it
  ungoverned and booked its spend to `anonymous`. The migrator's wildcard role bindings,
  described under [grants and hooks](#grants-and-hooks), keep existing access; narrow them.
- **A key whose stored `expires_at` has passed is refused with `401`**, and the refusal is
  audited. 1.5.5 enforced only the signed token's own expiry.
- **A disabled key stays disabled and a revoked key is permanent.** Token exchange answers
  `403` with `BUSBAR-4043` for an administratively disabled or revoked key. An admin `PATCH`
  to re-enable a revoked key answers `409` with `BUSBAR-4044`. Deleting the key lets the user
  mint a new one on the next exchange.
- **The hosted sign-in page at `/auth/token` is no longer byte-identical to 1.5.5.** Its copy button's fallback now removes the temporary element that held your key on every path, including when the browser refuses the copy; status, headers and the sign-in form are unchanged, and the page length grows by 96 bytes.
- **Admin authentication failures are rate limited.** Repeated failures from a source can
  trigger `429`. [Login attempt limits](configuration.md#login-attempt-limits)
- **An identity provider that is unavailable answers `503`, not `401`.** A rejected credential is
  still `401`.
- **A plane route's credential header no longer picks its verifiers.** Before 1.6.0 a route that
  named the header its caller's credential arrives in (the Bedrock routes: `authorization`, where
  SigV4 arrives) was judged by every configured identity provider reading that header, and was not
  served at all when none did. In 1.6.0 such a route runs `auth.chain` like every other route,
  unless you bind it: `pools.routes.<id>.auth_instances: [<provider>, ...]` (Bedrock routes 7 and
  28 to 31). Behaviour change: under a chain that admits anyone (`auth.chain: [anonymous]`) the
  Bedrock routes are now served to anonymous callers instead of being unmounted. To keep SigV4
  verification on them, name your `sigv4` provider in `auth.chain` (for example `[keys, aws]`) or
  bind it to those routes.
- **A plane route open to anyone refuses a bad credential.** A route a plane states as open to
  anyone (`CALLER_ANYONE`) still serves a caller who presents no credential, but a caller who
  presents one that does not verify is now refused with `401`; 1.5.5 ignored it on some such
  routes. A route that must ignore a presented credential (for example a push callback that
  carries the remote party's own bearer token) is stated `CALLER_PUBLIC` by its plane: it reads
  no credential and ignores one that is presented. Planes built for 1.6.0 state the class each
  route needs; see the [1.6.0 SDK](plugin-sdk-migration-1.6.md).
- **New: delegated credentials (`POST /auth/delegate`, `DELETE /auth/delegate/{id}`).** Off until
  `auth.policy.delegated_mint.enabled` is set; nothing changes for a 1.5.5 configuration. The
  path `/auth/delegate` and every path under it are core's: no plane or plugin route answers there. See
  [delegated credentials](delegated-credentials.md).
- `POST /api/v1/admin/ledger/amend-rate-history` needs only a `full` admin grant;
  `auth.operator_pub` is gone, so stop signing corrections.

### Configuration reading

- **YAML is read as YAML 1.2.** A NEL character (U+0085) is content, not a line break, and an
  alias bomb is refused even inside a field that is otherwise ignored. 1.5.5 differed on both;
  the owner accepted the differences.
- **A configuration refusal begins with its diagnostic code and ends with a link.** Each line
  reads `BUSBAR-NNNN: <what is wrong>. See <link>`, under a header that carries its own code (for
  example `BUSBAR-3131` on an export definition, under `BUSBAR-3015`). Update scripts that match
  the bare 1.5.5 text.
- The log filter is Busbar's own: `log: <filter>` in config.yaml (reloadable without a restart)
  or `--log <filter>` for one run, which a reload does not replace. `RUST_LOG` is not read; when
  it is set, the start says once that it is ignored. Nothing in a 1.5.5 file names a filter, so the
  upgrade rewrites nothing and its report says once where the filter now lives. A filter that does
  not read is one warning and `info` (1.5.5 also fell back to `info`, silently); it never stops
  the boot, and a reload with one keeps the filter in force. Per-target directives such as
  `busbar=debug,hyper=warn` work and `off` is honoured.
- A provider `api_key` reference that does not resolve refuses boot and any apply or reload.
  An upstream that needs no credential declares `api_key: none`; the migration does not insert it.
- `auth.policy.require_if_match` moves to `auth.require_if_match`. The old location is rejected
  as an unknown field.
- `advanced.response_headers.route_policy` is kept, still opt-in and off by default: the upgrade
  carries it as you wrote it (from config.yaml or the settings overlay), and its home is now
  `telemetry.response_headers.route_policy` (the old key is read there with one warning line). On,
  a data-plane answer core routed carries `x-busbar-route-policy` (the id of the route that served
  it) and `x-busbar-route-target` (the name of the member it was routed to, as you wrote it). 1.5.5
  put the policy name and the chosen model there; 1.6.0 puts the route id and the member name, and
  never a URL, address or credential. An answer that reached no member carries the policy header
  only; a request refused before routing carries neither.
- `advanced.rate_sweep_interval` is no longer a setting. The budget tables are swept on every tick
  of the usage writer, not on every 256th admission, so a quiet table is released too. A 1.5.5
  configuration (or settings overlay, or settings `PUT`) that carries the key still loads and
  applies: the value is ignored, never written back, and one warning line names the key at boot
  and on every apply. A value of `0`, which 1.5.5 refused, is ignored the same way.
- `advanced.worker_threads` still sets the data worker count, as in 1.5.5, read once at start: the
  upgrade carries a 1.5.5 value unchanged (a `0`, which 1.5.5 ignored, is removed with one report
  line). A count above 128, from the key or either variable, runs 128 as in 1.5.5, and 1.6.0 says
  so once at start; it is not refused. `BUSBAR_WORKER_THREADS` still wins over the key and
  `TOKIO_WORKER_THREADS` still stands in for an unset key, as in 1.5.5. Without any of them, one
  data worker runs per CPU core the process may use.
- Operator settings left `advanced` for their own sections: `advanced.upstream_http1_only` and
  `advanced.upstream_h2_prior_knowledge` (1.5.5 keys) are `outbound.http1_only` and
  `outbound.h2_prior_knowledge`; `advanced.response_headers.server_timing` (1.5.5) is
  `telemetry.response_headers.server_timing`; `advanced.tls`,
  `advanced.proxy_resolution` and `advanced.block_private_addresses` are under `outbound`,
  `advanced.trusted_proxies` and `advanced.forwarded_header` are `client_address.trusted_proxies`
  and `client_address.header`, and `advanced.shutdown.deregister_delay` is
  `shutdown.deregister_delay`, whose default is now none (v1.5.5 had no interval). A configuration
  carrying an old key loads and behaves the same: the value is carried to the new home (a new key
  also written wins), one warning line names the move, and the old key is never written back.

### Plane names in integrations

Use **models, tools, agents, streams and decisions** for the five planes. Match plugin diagnostics on the implementation identity as well as the number. For example, the tools catalog contains `BUSBAR-busbar-plane-tools-7108`. Model, tool and agent diagnostic catalogs use the corresponding `busbar-plane-models`, `busbar-plane-tools` and `busbar-plane-agents` prefixes. The streams diagnostic catalog in this build still contains `BUSBAR-busbar-plane-streaming-7110`. Keep that spelling in alert rules for this build.

| Former plugin identity | Current identity |
| --- | --- |
| `busbar-plane-llm` | `busbar-plane-models` |
| `busbar-plane-mcp` | `busbar-plane-tools` |
| `busbar-plane-a2a` | `busbar-plane-agents` |
| `busbar-plane-streaming` | `busbar-plane-streams` |

A client that starts Busbar with `--stdio` supplies `BUSBAR_<INSTANCE>_STDIO_CREDENTIAL`. Use the served instance name in uppercase, replacing punctuation with underscores. For the `busbar-plane-tools` instance this is `BUSBAR_BUSBAR_PLANE_TOOLS_STDIO_CREDENTIAL`. Keep the protocol words (`mcp`, `a2a`) in connection entries and use the existing wire paths. The models plane still declares `pools:` and grants pools through `allowed_pools`.

### Plugins and diagnostics

- **1.5.5 plugins are refused.** Each plugin ABI version is its 1.5.5 value plus one and must
  match exactly. A 1.5.5 build, including the published 1.5.5 stores, is refused cleanly with an
  explanation, an audit record and a download link; rebuild or install the 1.6.0 release.
  Third-party authors follow the [SDK migration note](plugin-sdk-migration-1.6.md).
- **A plane plugin built before unit sums is refused at load.** A plane image that ledgers
  a class in the unit earlier releases summed by themselves is refused (`describe.usage_class`),
  because core no longer sums anything itself and a limit or budget could not count its usage;
  upgrade the plugin (it states those classes as counts and declares its own sum).
- **Plugin diagnostic codes are in plugin form.** Core codes are `BUSBAR-NNNN`. Every plugin,
  first-party or not, uses `BUSBAR-<PLUGIN>-NNNN`; a bad or duplicate declaration is refused for
  that plugin only, is audited, and boot continues. The 1.5.5 plugin codes 7070 to 7073 are now
  in that form. Update log matching.
- A URL-userinfo credential is sent only over a secured connection; http userinfo to a private
  host is refused at dial time and audited.
- **The `busbar-transport-tcp` and `busbar-transport-stdio` plugins are gone; nothing you configured
  changes.** Busbar itself now listens on and dials every TCP socket and runs and frames
  `transport: stdio` child-process servers, so the two plugins had no work left and are not in
  the 1.6.0 distribution. A copy of either left in the plugins directory is accepted and ignored,
  with one notice per plugin at boot; it is never loaded and never stops the boot. Remove it at
  your convenience. A `transport:` entry in an older configuration that names the module
  `tcp` or `stdio` is removed by the upgrade, with one line in its report. One difference you may notice: a line from a `transport: stdio` server may be
  at most 4 MiB. The stdio plugin's line limit was a setting
  (`limits.request_body_max_bytes` on a `transport: stdio` entry); 1.6.0 does not read that
  setting and caps every line at 4 MiB. The upgrade adds one extra report line when it finds one.
- **The four exporters 1.5.5 linked in are separately installed plugins.** `prometheus`,
  `otlp`, `request-log-webhook` and `request-log-file` are `busbar-export-prometheus`,
  `busbar-export-otlp`, `busbar-export-webhook` and `busbar-export-file`, not linked into the
  default build. The upgrade keeps each `export:` instance that names one as written and adds
  `uninstalled: { accept: skip, reason: "..." }` to it, with one report line naming the plugin to
  install, so the deployment boots. Until that plugin is installed the instance is skipped with
  a warning at every boot and exports nothing (no `/metrics`, no request log). Install the plugin,
  then remove the acceptance; see [`export`](configuration.md#export).

### Hook signal, export stream and export field names

1.6.0 names kinds, never a plugin: every hook signal, export stream and export field whose 1.5.5 name carried a plugin word (model, pool, tool, prompt, completion, decision, token, message, finish reason) has a kind-generic name. Stream numbers and field bits do not move; hook signal bits after the removed `request_tool_count` move down by one. A hook's `signals:` list and an export's `streams:` and `fields:` lists take the 1.6.0 names; a 1.5.5 name there is refused. Every 1.5.5 name has exactly one row below (`abi-1.5.5-to-1.6.0.tsv`, checked against the code by `abi_1_5_5_wire_mapping`).

- `request_tool_count` is removed from core, with the hook request flag `REQUEST_HAS_TOOLS` and the projection fact `PJ_TOOL_COUNT` (0x13): a count of declared definitions has no meaning common to every kind. A plane that has one states it as its own projection field, which a hook receives by that name.
- A hook's `rewrite` reply names its injected definitions array `definitions` (1.5.5: `tools`). The reply may carry only `messages` and `definitions`; a reply with any other key, the old `tools` included, is refused whole and the hook's failure policy applies, so a hook that stripped definitions with `"tools": []` is never silently bypassed. Hook images produce this key, not the config, so the migrator moves nothing: rebuild the hook.
- `prompts` (7) and `completions` (8) stay reserved and never produced, as `request_content` and `response_content`; `content` (9) is the one content stream.
- `decisions` is the routing-provenance stream: `routing`.

| Vocabulary | 1.5.5 name | 1.6.0 name | 1.6.0 number | Note |
|---|---|---|---|---|
| export-stream | `metrics` | `metrics` | 0 | unchanged |
| export-stream | `logs` | `logs` | 1 | unchanged |
| export-stream | `traces` | `traces` | 2 | unchanged |
| export-stream | `costs` | `costs` | 3 | unchanged |
| export-stream | `decisions` | `routing` | 4 | renamed |
| export-stream | `events` | `events` | 5 | unchanged |
| export-stream | `identity` | `identity` | 6 | unchanged |
| export-stream | `prompts` | `request_content` | 7 | renamed; reserved, never produced, superseded by content; number 7/8 kept |
| export-stream | `completions` | `response_content` | 8 | renamed; reserved, never produced, superseded by content; number 7/8 kept |
| export-field | `correlation_id` | `correlation_id` | 0 | unchanged |
| export-field | `ts` | `ts` | 1 | unchanged |
| export-field | `ingress_protocol` | `ingress_protocol` | 2 | unchanged |
| export-field | `pool` | `member_set` | 3 | renamed |
| export-field | `model_requested` | `member_requested` | 4 | renamed |
| export-field | `model_served` | `member_served` | 5 | renamed |
| export-field | `provider` | `provider` | 6 | unchanged |
| export-field | `outcome` | `outcome` | 7 | unchanged |
| export-field | `status` | `status` | 8 | unchanged |
| export-field | `latency_ms` | `latency_ms` | 9 | unchanged |
| export-field | `trace_id` | `trace_id` | 10 | unchanged |
| export-field | `span_id` | `span_id` | 11 | unchanged |
| export-field | `parent_span_id` | `parent_span_id` | 12 | unchanged |
| export-field | `name` | `name` | 13 | unchanged |
| export-field | `start` | `start` | 14 | unchanged |
| export-field | `duration_us` | `duration_us` | 15 | unchanged |
| export-field | `ingress` | `ingress` | 16 | unchanged |
| export-field | `op` | `op` | 17 | unchanged |
| export-field | `lane` | `lane` | 18 | unchanged |
| export-field | `model` | `member` | 19 | renamed |
| export-field | `tokens_in` | `units_in` | 20 | renamed |
| export-field | `tokens_out` | `units_out` | 21 | renamed |
| export-field | `cost_cents` | `cost_cents` | 22 | unchanged |
| export-field | `subject` | `subject` | 23 | unchanged |
| export-field | `identity_provider` | `identity_provider` | 24 | unchanged |
| export-field | `key_id` | `key_id` | 25 | unchanged |
| export-field | `groups` | `groups` | 26 | unchanged |
| export-field | `candidates` | `candidates` | 27 | unchanged |
| export-field | `excluded` | `excluded` | 28 | unchanged |
| export-field | `selected` | `selected` | 29 | unchanged |
| export-field | `failovers` | `failovers` | 30 | unchanged |
| export-field | `hooks` | `hooks` | 31 | unchanged |
| export-field | `seq` | `seq` | 32 | unchanged |
| export-field | `prev_hash` | `prev_hash` | 33 | unchanged |
| export-field | `kind` | `kind` | 34 | unchanged |
| export-field | `actor` | `actor` | 35 | unchanged |
| export-field | `resource` | `resource` | 36 | unchanged |
| export-field | `messages` | `request_items` | 37 | renamed |
| export-field | `content` | `content` | 38 | unchanged |
| export-field | `finish_reason` | `end_reason` | 39 | renamed |
| hook-signal | `requested_model` | `requested_member` | 0 | renamed |
| hook-signal | `request_total_chars` | `request_total_chars` | 1 | unchanged |
| hook-signal | `request_message_count` | `request_message_count` | 2 | unchanged |
| hook-signal | `request_tool_count` | removed | - | removed from core: no generic meaning; a plane that has a count of declared definitions states it as its own projection field |
| hook-signal | `request_system_chars` | `request_system_chars` | 3 | unchanged |
| hook-signal | `candidate_breaker_state` | `candidate_breaker_state` | 4 | unchanged |
| hook-signal | `candidate_error_rate` | `candidate_error_rate` | 5 | unchanged |
| hook-signal | `candidate_latency_p95_ms` | `candidate_latency_p95_ms` | 6 | unchanged |
| hook-signal | `routing_policy` | `routing_policy` | 7 | unchanged |
| hook-signal | `response_tokens_out` | `response_units_out` | 8 | renamed |
| hook-reply | `messages` | `messages` | 0 | unchanged |
| hook-reply | `tools` | `definitions` | 1 | renamed: rewrite reply key; a reply still carrying the old key is refused, never ignored |
| hook-budget | `bucket_id` | `bucket_id` | 0 | unchanged |
| hook-budget | `budget_group` | `budget_group` | 1 | unchanged |
| hook-budget | `pool` | `member_set` | 2 | renamed: the budget bucket's member-set scope in the hook routing context (`context.budget[]`); absent on a group-wide bucket, as in 1.5.5 |
| hook-budget | `spend_micros_at_current_rate` | `spend_micros_at_current_rate` | 3 | unchanged |
| hook-budget | `remaining_micros` | `remaining_micros` | 4 | unchanged |
| hook-budget | `window_start` | `window_start` | 5 | unchanged |
| hook-budget | `budget_period` | `budget_period` | 6 | unchanged |

### Requests and callers

- **A request that repeats a key Busbar decides on is refused.** The models plane answers `400`
  with an audited refusal when the top-level JSON repeats `model`, `stream`, `max_tokens` or
  another routing or budget key, rather than forwarding the shadowed value.
- **A malformed rewrite under fallback forwards the original request unmodified** to the named
  fallback; it never forwards a half-rewritten one.
- **A Decisions policy hook that rejects returns the native interface's generic refusal**, not
  the hook's own message text. Status codes, refusal types and the no-upstream-call guarantee
  are unchanged.
- **Embedding floats are written as the shortest `f32` text.** A consumer that compared the old
  longer text byte for byte sees different digits for the same value.
- **A hook with `on_error: reject` whose transform fails answers `503`;** 1.5.5 passed the
  request through.
- **A request that asks for a stream gets a stream** in the caller's dialect, even when the
  upstream answered with one whole body.
- **An explicit operator-acknowledged open relay stays available** as an audited opt-in for pools
  that claim it; it is never the default.
- **A2A `ListTasks` is answered by Busbar from the caller's own task records**, never relayed
  to the agent, whose own list names every caller's tasks. It lists only tasks the caller
  created through Busbar on the agent named, as `{id, status: {state}}` without context,
  history or artifacts (read a task with `GetTask`). A non-empty `contextId`, a set
  `statusTimestampAfter` and `includeArtifacts: true` are refused with `INVALID_PARAMS`. A
  caller holding more than 256 tasks across all agents is refused (`UNSUPPORTED_OPERATION`)
  rather than given a truncated list. See [`ListTasks`](https://github.com/GetBusbar/busbar-plane-agents/blob/main/docs/a2a.md#listtasks).
- **Plane trust approvals are keyed by plane instance name** and their digests are written
  `sha256:<hex>`. A 1.5.5 A2A `fingerprint` in another form reads as drift until you approve the
  agent again.
- **A loopback browser `Origin` is no longer admitted implicitly.** 1.5.5 admitted
  `http://localhost`, `http://127.0.0.1` and `http://[::1]` on every listener, so a tunnel
  (ngrok, cloudflared) that reaches a public listener from loopback bypassed the DNS-rebinding
  defence. In 1.6.0 an `Origin` is admitted only when it is listed exactly, scheme and port
  included, in the MCP section's `allowed_origins`. A local inspector or dev UI that drove the
  deployment from a browser is refused until you list its origin, e.g.
  `allowed_origins: ["http://localhost:6274"]`. Agents send no `Origin` and are unaffected.

### Support policy

Each `x.y` line receives security fixes until the later of 12 months after `x.y.0` or 6 months
after the next `x.y.0`. 1.5.5 is the only supported source for this upgrade.
