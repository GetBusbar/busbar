# Operations

Running Busbar in production. Each topic lives in one place; where another page owns the full
reference, this page links to it.

- [Running multiple instances (HA)](#running-multiple-instances-ha)
- [Configuration and validation](#configuration-and-validation)
- [TLS and mTLS](#tls-and-mtls)
- [Health, readiness and shutdown](#health-readiness-and-shutdown)
- [Monitoring](#monitoring)
- [Circuit breaker, health probing and failover](#circuit-breaker-health-probing-and-failover)
- [Governance and the admin API](#governance-and-the-admin-api)
- [Platforms: ARM and Windows](#platforms-arm-and-windows)
- [Backup and restore](#backup-and-restore)
- [Troubleshooting](#troubleshooting)

## Running multiple instances (HA)

1. **Run N identical nodes behind a load balancer.** Every node gets the same `config.yaml` and
   providers catalog. The balancer health-checks each node on `GET /readyz` and routes around a
   node that answers `503`; supervisors restart on `GET /livez` only (see
   [Health, readiness and shutdown](#health-readiness-and-shutdown)). On Kubernetes this is a
   Deployment with several replicas, a Service and a PodDisruptionBudget; on VMs, N hosts behind
   nginx, HAProxy or a cloud L4/L7 balancer.
2. **Point every node at the same durable shared store.** Configure the same `store:` plugin and
   settings on every node (see [`store`](configuration.md#store)). `store: { module: memory }` is
   RAM in one process: each node would hold its own keys, usage and configuration, all lost on
   restart. The base `store:` is also where runtime configuration lives
   ([Config mutability](#config-mutability-locked--overlay)). A node keeps serving the
   configuration it last loaded: after an admin change made through one node, run
   `POST /api/v1/admin/config/reload` on each of the others, or run with `config.locked: true` and
   roll out `config.yaml` changes to every node.
3. **Use the same signing key on every node.** Point every node's `auth.signing_key` at the same
   secret reference. A virtual-key token minted on one node is verified on another, so a node with
   a different key refuses it. Generate the key once (`busbar --generate-signing-key`) and store it
   as a shared secret; never let each node resolve its own.
4. **Turn on sticky sessions if you use session affinity.** Pool `affinity` pins a session to a
   lane within one node. If clients depend on it, make the balancer route a session to the same
   node (by the affinity header, `x-session-id` by default, or a cookie). MCP transport sessions
   are also held by one node: clients reconnect after that node restarts.
5. **Set the deregistration delay.** Set `shutdown.deregister_delay` to the balancer's
   health-check period times its failure threshold, and size the supervisor grace period from it
   ([Readiness propagation before shutdown](#readiness-propagation-before-shutdown)).
6. **Give every replica a startup budget for the first start** (next section).

What stays per node:

- **Circuit-breaker and target health.** Each node learns upstream health from its own traffic, on
  every plane. A new node re-learns within seconds; nothing needs sharing.
- **Governance state in `store: memory` is per-instance; enforcement is per-node either
  way.** The `store:` block is optional and literal in 1.6.0: absent means no store, and features that keep records are refused by name (BUSBAR-3120); the first 1.6.0 boot of a 1.5.5 config inserts `store: {module: memory}`; `memory` is ephemeral RAM per instance. A cluster-shared
  store plugin genuinely shares keys and the token ledger across N nodes (but
  NOT the durable audit log - see below), and each node's write-behind flush ships
  ADDITIVE per-(model, tier) token deltas so the store converges on the true fleet
  totals. Hard caps (`requests`, `tokens`, `budget`) hold across the **fleet** on any
  store that is not `memory`: each node admits only against credit it has reserved from
  the shared store, and the store hands out credit by an atomic conditional write that
  never lets the fleet's reserved total pass the cap. So N nodes together admit no more
  than one node would. A node reserves credit only when its own runs out, asking for what the next request
  needs plus as much again as it has already spent in the window (never more than is
  left), so a busy node touches the store less and less often. Once the fleet's credit
  is spent, every node answers 429 until the window rolls; if a node cannot reach the
  store to reserve, it answers 429 without a `Retry-After`. Tokens are still counted when the response lands,
  so a `tokens` or `budget` cap can be overshot by the tokens of requests already in
  flight, exactly as on one node. Credit a node reserved but did not spend is returned
  at graceful shutdown. A node that crashes keeps its unspent credit until the window
  rolls, so the fleet may admit slightly less than the cap, never more.
- **Every node writes the durable admin audit log, each to its own chain.** A node
  appends its audit rows to a hash chain of its own in the shared store, named by
  the node id boot allocates it (`node_<16 hex>`, the id `core/process` lists; a
  restarted process is a new node and opens a new chain). Sequence numbers and
  `prev_hash` count within that chain, so no node waits on, retries against or
  overwrites another, and no node ever detaches its durable sink because another
  exists. Every boot verifies every chain on its own: a break is reported for the
  chain it is in and hides no other. A store upgraded from 1.5.5 keeps its single
  chain as the closed chain `admin`, read and verified in place, never appended to
  or rewritten. `GET /audit` reads the store, so every instance answers for the whole
  fleet: without `chain=` it merges every chain by time (each row names its `chain`;
  each page lists every chain with its retained range and count, so a missing row
  shows); with `chain=<id>` it serves that chain in `seq` order, the exact feed to
  follow per node when you need every row (`complete` is only claimed for one
  chain). The exported `events` stream carries the chain as `node_id`. The store
  alone cannot show a whole chain, or a chain's newest rows, being deleted: keep the
  exported stream as the external record.

So: scale out freely behind an LB. Over a shared store the hard caps hold for the whole
fleet; over `store: memory` every node enforces its caps alone.

### First start with several replicas

On an empty shared store, one replica performs the dataset's first start while the others wait. A
waiting process binds **no listener**, so no probe answers until it is admitted. It logs, on its
first wait and every 10 s after (`BUSBAR-9013`):

```text
waiting on first start of this dataset by writer <id>: last change <n> s ago, takeover in <m> s if it stays unchanged. ...
```

It is admitted as soon as the owner publishes. If the owner's progress (its birth record, writer
row and, during a 1.5.5 import, the import progress row) stays unchanged for the stall window, 90 s
plus 35 s per plane the owner already completed, one waiter takes the first start over
(`BUSBAR-9014`) and finishes it.

The window lives in memory, so **killing a waiter early resets its wait**; if every replica is
killed early, a crashed first-start owner is never replaced. Give each replica a startup budget of
at least **200 + 105 x P seconds**, where P is the number of conditional-records planes
configured: on Kubernetes a `startupProbe` whose `failureThreshold x periodSeconds` covers it (the
README example ships 10 s x 100 = 1000 s, enough for P <= 7), or a systemd/VM supervisor start
timeout. Liveness and readiness probes start only after the startup probe succeeds.

Only crashes, SIGKILL and hangs need this budget. A replica that refuses boot cleanly, or receives
SIGTERM/SIGINT (a probe kill or pod deletion, inside `terminationGracePeriodSeconds`) while it owns
the first start, retires its own writer on the way out (`BUSBAR-9017`), and the next start takes
over at once.

**The 1.5.5 upgrade boot.** The first boot of 1.6.0 over a 1.5.5 dataset adds M, all migration time
before the listener binds: each store's data step, any pre-admission check, and the import of 1.5.5
records. M grows with the 1.5.5 audit and usage history; raise the startup budget by M for that boot
(measure it on a copy). A store's data step (and a pre-admission check) is one transaction that a
kill rolls back, so it restarts from zero: the budget must cover each of them whole, or the upgrade
never completes. Only the record import resumes: a probe that fires during it sends SIGTERM, the
owner hands over on exit, and the next process resumes from the records left, so during the import a
short budget slows the upgrade and loses nothing.

## Configuration and validation

### Process configuration

Busbar is a single native binary configured by `config.yaml`, the providers catalog and the
environment variables those files reference.

Two optional CLI flags name the input files:

- `-c <path>` / `--config <path>` (also `--config=<path>`): path to config.yaml.
  Precedence: **`-c`/`--config` > `BUSBAR_CONFIG` > `/etc/busbar/config.yaml`** (default).
- `--providers <path>` (also `--providers=<path>`): path to the providers catalog.
  Precedence: **`--providers` > `providers_file:` in config.yaml > `providers.yaml` next to the
  resolved config.yaml** (default).

When a flag overrides a lower layer the operator also set (a different `BUSBAR_CONFIG`, or a
`providers_file:` in config.yaml), boot logs a notice naming both.

| Env var | Purpose |
|---|---|
| `BUSBAR_CONFIG` | Path to config.yaml (default `/etc/busbar/config.yaml`). Overridden by `-c`/`--config`. |
| Provider key vars | Named by each provider's `api_key: { env: ... }` reference (e.g. `ANTHROPIC_KEY`). |
| Token/secret vars | Anything referenced via `${VAR}` or `{ env: VAR }` in either file. |

`RUST_LOG` is not read: the console log filter is `log:` in config.yaml (reloadable) or
`--log <filter>` for one run (see [`log`](configuration.md#log)). A few variables are read for
specific purposes: `BUSBAR_DATA_DIR` (the plugin registry's data directory when plugins are
enabled), `BUSBAR_RESTORE_WITNESS` (this node's [restore witness](#restore-detection) file),
`BUSBAR_RECORD_BOOTSTRAP_RECEIPT` (see
[cold record bootstrap](operations/cold-record-bootstrap.md)), and `BUSBAR_INCREMENTAL_SCAN` (opts the
admission gate into its incremental-scan tenant).
Launch variables 1.5.5 read are converted at start, each named in one
`BUSBAR-3029` line; see [the upgrade guide](migration-1.6.md#environment-inputs).

**Worker threads.** The request path is CPU-bound (parse, translate, serialize), so throughput
scales with data-plane workers. On unix each worker is a **pinned single-threaded runtime with its
own `SO_REUSEPORT` listener** on the data port, and the kernel spreads accepted connections across
them; the admin plane and background tasks run on a separate control-runtime thread. The count is
[`advanced.worker_threads`](configuration.md#advancedworker_threads) (at most 128 run, read once at
start) when the configuration states it, with `BUSBAR_WORKER_THREADS` winning over it and
`TOKIO_WORKER_THREADS` standing in for an unset key, as in 1.5.5 (each said once,
[BUSBAR-3029](diagnostics.md)); without any of them Busbar runs **one worker per CPU core the
process may use** (`available_parallelism`, which follows the process's CPU affinity and cpuset
and, on Linux, the container's CPU limit). Each worker carries a
thread stack and, on glibc, its own malloc arena, so idle memory grows slowly with the count; for a
footprint-sensitive sidecar set `advanced.worker_threads` to 1 or 2. The workers
are threads named `busbar-core-0` … `busbar-core-N-1`, and `ss -tlnp` shows N listen sockets on the
data port.

**A worker held by a hung plugin stops taking connections.** A plane plugin is called directly on
the worker serving the request. If a plugin entry passes its watchdog ceiling, Busbar quarantines
the instance (`plugin_hung` in the log), but the call still holds that worker's thread. At the next
housekeeping tick (`advanced.usage_flush_interval_ms`) Busbar finds the held worker and closes its
listener (`core_stopped`, with the worker's index): it leaves the `SO_REUSEPORT` group and the
kernel sends new connections to the other workers. Connections already queued on that listener are
**reset** unless `net.ipv4.tcp_migrate_req = 1` (Linux 5.14+) moves them to another worker. When the
plugin call returns, the worker rejoins with a new listener (`core_resumed`). A call that never
returns keeps that worker out until the process restarts; with one worker, new connections queue in
the kernel until the call returns. A data door listening through a carrier plugin stops and resumes
admitting the same way, but connections the carrier accepted meanwhile wait in the carrier.

Startup is fail-loud: an unset `${VAR}`, an unknown provider reference, an unknown protocol or auth
mode, or an invalid `on_exhausted` action stops the process with a diagnostic. A provider whose
`api_key` reference does not resolve refuses boot (`BUSBAR-8020`), and refuses an admin
apply/reload the same way; declare `api_key: none` for an upstream that takes no credential. A
configuration with no `auth:` block, or with an empty `auth.chain: []`, is refused; the open
posture is written explicitly as `auth: { chain: [anonymous] }` with `auth.role_bindings.anonymous`
naming what such a caller may reach.

Upstream requests time out after `limits.upstream_request_timeout_secs` (default 300 s), and the
client pools up to `limits.idle_conns_per_host` (default 8192) idle keep-alive connections per
upstream host. Both are read at boot.

### Config mutability (`locked` + `overlay`)

The top-level `config:` block governs whether the admin API may change config at runtime. Changes
persist only in the configured Store. A durable Store keeps hooks, groups, settings, plugin version
pins and named definitions across restart; an ephemeral Store loses them on restart.

```yaml
config:
  locked: false                 # false = mutable (admin API may change config); true = immutable
```

- **`locked: true`** is an immutable/GitOps deployment: admin-API config mutations are *refused*
  (edit config.yaml and `POST /config/reload` instead), and the Store overlay is ignored.
- Mutable management requires the Store's atomic conditional-record capability. Every mutation
  persists before its config generation is published; failed persistence refuses the mutation.
- 1.5.5 `config.overlay` file/boolean selectors are refused by configuration parsing. The first
  1.6.0 boot of a 1.5.5 config removes the selector, keeps `config.locked`, and imports the old file
  overlay into the Store. Serving does not read `BUSBAR_CONFIG_OVERLAY` or use files as overlay
  state. A read-only config directory has no effect on Store persistence.
- The base `store:` is the overlay anchor. Boot opens that Store and recovers the complete overlay
  before opening hooks, planes or exporters. An unavailable, incomplete, corrupt or newer Store
  overlay refuses boot; `--config-only` boots from the base inputs alone and leaves the Store
  records untouched. It affects boot only: a later admin reload, apply or config write re-merges
  the Store overlay and persists to it. `--validate` never opens a Store.
- A live reload keeps the same anchor. Changing the base `store:` selects a different anchor at
  the next boot; move its state deliberately. There is no fallback to an old anchor.
- A running generation pins the overlay head it recovered. After another node updates the
  overlay, this node must complete a reload before it can mutate config again. A failed rebuild
  leaves the old generation serving, and refuses further mutations when the Store head has changed.
- The anchor Store and the secret modules needed to open it must satisfy the base trust policy
  before their Store-held version pins are read. A plugin rollback that would make one of those
  bootstrap dependencies unavailable is refused before its pin is persisted.

### Validating configuration (`busbar --validate`)

`busbar --validate` runs the load, resolve and validate pipeline boot runs, then exits without
starting the server. It binds no port, starts no server tasks, opens no application Store and makes
no network call, so it is safe in CI and against a config edited on a live host before you reload
it. It does read the files your `file:` secret references name, and it runs plugin preflight: every
plugin manifest is checked (signature and trust, conflicts, ABI and version floors), and authorized
native grammar and check callbacks may run.

```sh
busbar --validate -c ./config.yaml --providers ./providers.yaml
# ok: config valid — 2 provider(s), 2 model(s), 1 pool(s)
#   ...
#   note: 1 env var(s) referenced but unset here — required at runtime: BUSBAR_CLIENT_TOKEN
```

- **Exit `0`** = valid; **`1`** = errors (the diagnostics boot prints: invalid YAML, removed keys,
  dangling pool/lane references, malformed auth chains, cert-file and `base_url`/`path` SSRF
  violations). Use it as a CI gate: `busbar --validate && deploy`.
- **`${VAR}` interpolation needs no value here.** An unset `${VAR}` is reported in a `note:`
  ("required at runtime") rather than failing. At boot it is a hard error.
- **`env:` and `file:` secret references are resolved, and one that cannot resolve fails the
  run.** That covers `providers.*.api_key`, `tls.cert` / `tls.key` / `tls.client_ca` (and the
  `admin_tls` equivalents), `auth.signing_key` and the operator-credential token. A CI job
  therefore needs the variables and files the deployment has. A reference served by a secret
  plugin is not resolved here.
- Honors `-c`/`--config`, `--providers`, `BUSBAR_CONFIG` and `--config-only` exactly as boot does.
  Passing does not guarantee boot, plugin readiness or backend reachability.

### Inspecting the SSRF denylist (`busbar --print-metadata-blocklist`)

Outbound destinations are checked against a cloud-metadata denylist, so a compromised or mistyped
config cannot turn Busbar into a reader of your instance credentials. The enforced list is the
built-in set plus `security.blocked_metadata_hosts`. This flag prints it, one entry per line, and
exits `0`, or exits `1` when boot would be refused for a reason that is not the config file itself:

```sh
busbar -c ./config.yaml --print-metadata-blocklist
```

- The built-in set always prints, so the flag works before a deployment is wired up.
- Your `security.blocked_metadata_hosts` entries are appended when the config (`-c`/`--config`,
  else `BUSBAR_CONFIG`) interpolates and parses. If it does not, the flag prints the built-in set
  alone and says so on stderr. A file that cannot be read is skipped silently, so check the path.
- Every host printed is refused for every outbound connection; there are no allow-overrides
  (BUSBAR-3136). See [`security`](configuration.md#security).

<a id="inbound-tls--mutual-tls-mtls"></a>

## TLS and mTLS

Inbound TLS, mutual TLS, certificate rotation and connection hardening are on their own page:
[Inbound TLS and mutual TLS](tls.md).

<a id="health--readiness"></a>
<a id="listeners-and-health-checks"></a>

## Health, readiness and shutdown

| Route | Listener | Access and purpose |
| --- | --- | --- |
| `/livez` | Data and admin listeners | Authentication exempt; listener TLS/mTLS still applies. Process liveness only, independent of upstreams and the store. Use it for restart-triggering liveness and startup probes. |
| `/readyz` | Data and admin listeners | Authentication exempt; listener TLS/mTLS still applies. `200 ok` when configured planes, usable lanes, governance custody and journal admission are ready, else `503 not ready`. A side-effect-free snapshot; it does not probe a remote store. Use it for readiness and load-balancer checks. |
| `/healthz` | Data and admin listeners | Observational response, kept for compatibility. From the first shutdown signal it answers `503 draining`, as `/readyz` answers `503`, so a balancer that checks either routes around a draining node. |
| `/stats` | Data listener | Per-lane health snapshot and pool membership, JSON; behind the auth chain. Field reference: [observability → /stats](observability.md#stats). |
| `/metrics`, `/metrics/hooks` | Admin listener only, with admin auth (the data listener never serves them) | See [observability → /metrics](observability.md#metrics). |
| `/api/v1/admin/*` | Admin listener, default `127.0.0.1:8081` | The configured admin authentication; a network-exposed admin listener requires mTLS unless explicitly waived. |

An upstream outage can make `/readyz` or `/healthz` return `503` while the process is healthy,
which is why restarts key on `/livez`. `busbar --validate` checks configuration, not the running
process.

### Readiness propagation before shutdown

The first operator signal, or an admin restart, makes `/readyz` return `503` and `/healthz` return
`503 draining` at once. `/livez` is
unaffected. Listeners, request handling and credential refresh continue for
`shutdown.deregister_delay` (default none, `0s`..`300s`, captured at boot; set it to your load
balancer's health-check period times its failure threshold, see
[`shutdown`](configuration.md#shutdown)). Then listeners drain and the fixed 20-second engine
drain starts. Repeated requests do not restart the allowance. A persistence safety failure skips the
allowance; a second OS signal skips it and ends the drain at once.

Set the supervisor grace period to at least `deregister_delay + 20s + 6s + operator margin`: 26 s
before margin with the default, so the Kubernetes example uses 40 s. The allowance cannot
guarantee delivery through an arbitrarily slow external load balancer.

During a rolling deploy, remove the draining node from rotation when readiness falls. Once listeners drain, an in-flight request can finish inside the drain window. A held session is told the service is restarting. A plane that supports an ending notification can send final messages before the transport closes (WebSocket close code `1012`). A realtime client should reconnect through the load balancer and open a new session on a ready node.

### Exit statuses

| Status | Meaning | Operator action |
|---|---|---|
| 0 | Clean: the writer retired | none |
| 75 | Completed spend is durable, but the writer did not retire | safe to restart |
| 70 | Spend not persisted (`unpersisted` or `in_doubt` non-empty at the cut) | investigate the stderr evidence before restarting; money-loss signal |
| 143 | Signalled before the listener came up | restart |

- **systemd:** set `SuccessExitStatus=75`, never 70, so a 70 exit stays a failure that alerts.
- **Kubernetes:** a 75 exit shows as `Error`, but the restart is safe. Alert on 70.

## Monitoring

Metrics, `/stats` and the signals to alert on are documented in
[observability](observability.md): [metrics to watch](observability.md#metrics-to-watch), the
[metric reference](observability.md#metric-reference), and how `/metrics` is served
([/metrics](observability.md#metrics)). Every operator log line carries a
`BUSBAR-NNNN` code; look it up in the [diagnostics catalog](diagnostics.md).

### Audit flusher stall

Each request hands its audit line to its own core's outbox. One flusher commits every core's lines
to the store as a group, every `advanced.usage_flush_interval_ms` (see
[`advanced.wait_for_commit`](configuration.md#advancedwait_for_commit)).

**What you see when it cannot commit** (store unreachable, disk full, the journal's custody failed):

- At the first failed flush, one warning: `audit flusher could not commit; retrying each tick`,
  with the reason.
- Once the last good commit is older than 2 seconds: one error `BUSBAR-2060`
  (`durability-stalled`). From then on, new requests that create a record are refused with the
  "durability unavailable" refusal (HTTP 503) and are not run. Health checks still answer. Requests
  already admitted finish. Lines already handed over stay in memory and are retried every tick; none
  are dropped.
- If the journal refuses to stage a line after accepting staging (its custody failed), that line is
  lost and `BUSBAR-2060` says so, with `reason=stage` and the count. Nothing from that flush is
  reported as committed.

**How to recover:** fix the store (free disk space, restore its reachability). No restart is needed.
At the next good commit the flusher logs `audit flusher committed again; durable service resumed`,
the refusal stops, and the held lines are committed in their original order. If the journal's
custody itself failed (a `native journal custody failed` reason), restart the engine. The restart
writes its signed after-restart notice, which marks the interval in which records can be missing.

## Circuit breaker, health probing and failover

Busbar learns target health from real outcomes and stops sending to a failing target; optional
active probes and in-flight failover sit on top. The full reference is on its own pages:

- [Circuit breaker](circuit-breaker.md): what is per pool and per lane, how failures are
  classified, the state machine, trip conditions, cooldown, hard-down, the MCP and A2A planes, and
  [active health probing](circuit-breaker.md#active-health-probing).
- [In-flight failover](failover.md): the first-byte boundary, the failover budget, context-length
  failover, session affinity and [pool exhaustion](failover.md#pool-exhaustion).
- [Reliability guide](reliability.md): how the layers fit together, with one worked example.

For triage: `/stats` shows each lane's `breaker_state`, `availability` and `dead_reason`; a rising
`outcome="exhausted"` on `busbar_requests_total` means pools are running out of healthy members.

A plugin instance has a breaker cell of its own ([Circuit breaker → Plugin instances](circuit-breaker.md#plugin-instances)):
a trip arms its kind's base cooldown (2 s for auth and store, 15 s for the other kinds) and each
failed recovery probe doubles it to the 120 s ceiling. To tune one instance, write
`plugins.breakers.<instance>` ([Configuration → `plugins.breakers`](configuration.md#pluginsbreakers));
what it omits keeps the kind's default, and a name no section configures is refused.

<a id="governance--the-admin-api"></a>

## Governance and the admin API

Data-plane callers authenticate with **signed, expiring virtual keys** (the built-in `keys`
verifier in `auth.chain`). Keys are managed over the admin API on the separate `admin_listen`,
guarded by `auth.admin_auth`: the operator credential sent as `Authorization: Bearer <token>`, or an
IdP role. The 1.5 `X-Admin-Token` header is not accepted.

**No default admin credential ships.** The `admin-tokens` module is configured with the SHA-256
digest of a token the operator generates, and refuses to open on a malformed digest or the digest of
an empty token. The host only sees the digest, so it cannot measure the token's length: generate the
token from at least 32 random bytes and keep it in an operator secret store.

**The operator credential is bound at process start.** A configuration reload or apply whose
operator credential differs from the running one, removes it, or adds one where the process started
with none, is refused as a whole: the running configuration keeps serving, the refusal says a
restart is required, and an `auth.operator.refused` audit row records it (without the credential).
To change the operator credential, edit `config.yaml` and restart; boot audits the credential it
accepts (`auth.operator.accepted`).

Where the rest lives:

- Minting, listing, rotating, disabling, revoking and deleting keys, and the scope lattice:
  [Admin API → Keys](admin-api.md#keys). A key expires (default 90 days; rotation does not renew
  it), and `DELETE` denylists its subject immediately.
- Groups, limits and how admission enforces them:
  [Configuration → Virtual keys and enforcement](configuration.md#virtual-keys-and-enforcement).
- Containing a self-serve key (disable, revoke, delete across sign-in and Refresh):
  [token exchange](token-exchange.md).

> Limit windows are per-process; hard caps hold across the fleet on a shared store
> (see the fleet notes above).

### When the admin auth plugin cannot recover

There is no break-glass credential: no spare account, role or configuration key. An admin auth
plugin that faults recovers on its own through the breaker probe, and while it is down the admin API
answers `503` with a `Retry-After` header. If it cannot recover (it was stopped for an integrity
failure, or its configuration is wrong), every admin call is refused, including
`POST /config/reload`, `POST /plugins/reload` and the reopen verb
(`POST /api/v1/admin/plugins/{kind}/{name}/reopen`, which reopens an open instance and never a
stopped one), because they need the admin API. The way out is on
the host: stop the process, fix the cause, start it again.

1. Read the cause. The audit row and the critical diagnostic written when the plugin stopped name
   its kind, instance and reason. Read them in the process log; no admin call is needed.
2. Fix it: replace the plugin artefact, or correct the `auth` block in `config.yaml`. Check the file
   with `busbar --validate`, which does not open the Store.
3. A wrong setting made through the admin API sits in the stored overlay, which is applied over
   `config.yaml`, so editing the file alone does not remove it. Start with `--config-only` (the
   overlay is not read and is left untouched) or set `config.locked: true` (the overlay is ignored),
   then repair the stored setting. See [Config mutability](#config-mutability-locked--overlay).
4. Restart. A start opens every instance fresh: a stopped state does not survive a restart, and the
   stop that caused it stays in the audit log.

Whoever can do this already controls the host and the configuration file, so it grants nothing new.
In a cluster, roll the pods with the fixed configuration or image.

**Stated limit.** With a single admin auth provider and no host access, there is no remedy. Busbar
adds no hidden way in.

## Platforms: ARM and Windows

### Running on 64-bit ARM — two builds, one release

Every release ships **two** 64-bit ARM Linux binaries. They are the same code from the same
pipeline; only the CPU generation they target differs:

| Build | ISA floor | Use it on | Binary asset | Container image |
| --- | --- | --- | --- | --- |
| Baseline | ARMv8.0 | Every arm64 Linux host, including Raspberry Pi 4 / Pi 400 / CM4 and other Cortex-A72/A53-class boards | `busbar-aarch64-unknown-linux-gnu.tar.gz` (the 1.5.5 asset name) | `getbusbar/busbar` (the multi-arch manifest's `linux/arm64` entry) |
| ARMv8.1 | ARMv8.1 (LSE) | AWS Graviton2+, Ampere, Google Axion, NVIDIA Grace, Raspberry Pi 5, Apple Silicon under Linux | `busbar-aarch64-unknown-linux-gnu-armv8.1.tar.gz` | none: run the archive |

**Why two:** ARMv8.1 added native atomic read-modify-write instructions (LSE). Built for the
ARMv8.0 baseline, atomic operations go through helper-function calls, measured at about 12% of
self-time under concurrent load on an ARM server. A multi-arch image cannot carry two `linux/arm64`
variants under one tag, so the image carries the baseline, which runs everywhere
(`release/release-targets.json`). On LSE hardware, run the `-armv8.1` archive for the extra
throughput.

**Symptoms of the wrong choice:** the `-armv8.1` build on an ARMv8.0 board dies at once with
`SIGILL` / "illegal instruction"; use the baseline. The baseline on modern hardware runs correctly
but leaves atomic-heavy throughput on the table. `busbar --build-info` names the build: the
`-armv8.1` build prints `target-features=+lse`, the baseline `target-features=default`.

Both are built with PGO, checked by the same per-artifact contract, and listed in the same
release-key-signed `SHA256SUMS` (see [Verifying a busbar release](verify.md)).

### Running on Windows

`x86_64-pc-windows-msvc` is a release target (`busbar-x86_64-pc-windows-msvc.zip`, built without
PGO). Platform differences:

| Area | On unix | On Windows |
|---|---|---|
| **Operator-supplied config and secret files** (`config.yaml`, `file:` references) | Restrict with file and directory permissions | Restrict with filesystem ACLs; Unix mode bits do not apply. |
| **Plugin staging** ([plugins](plugins.md)) | Per-process staging dir `0700`, file `0600`; the boot sweep removes staging left by a crashed process | Directory and file inherit the `%TEMP%` ACL (per-user in a default setup). The **boot sweep removes nothing**: it cannot tell whether the prior process is dead, so an abandoned staging directory accumulates per crash under `%TEMP%`. This costs disk, not integrity: a staged file is regenerated from the verified in-memory bytes on every load. |
| **Durable write** (`fsync` of the directory after a rename) | The directory entry is fsynced, so a publish survives power loss | **Not performed**. File contents are still fsynced before the rename, so a power loss can lose the rename (old file, or no file) but never yields a torn file. |
| **Orderly shutdown** | `SIGINT` and `SIGTERM` both drain | Busbar handles `CTRL_C`, `CTRL_BREAK`, `CTRL_CLOSE` and `CTRL_SHUTDOWN` (Ctrl+C, Ctrl+Break, a closing console, `docker stop` on a Windows container, machine shutdown). `TerminateProcess` (Task Manager "End task", `taskkill /F`) cannot be intercepted and does **not** drain. |
| **Data-plane topology** | One pinned single-threaded runtime per worker, each with its own `SO_REUSEPORT` listener | One multi-threaded data runtime (threads `busbar-data`) with one listener, sized by the same worker count; `SO_REUSEPORT` load distribution has no Windows equivalent. |

**Run busbar under a service wrapper.** Busbar 1.6.0 is not a native Windows service: it does not
register with the Service Control Manager. To run it as a service, use a service wrapper that
starts `busbar.exe` as a console process and stops it by sending Ctrl+C or Ctrl+Break, with a stop
timeout of at least the drain budget: `deregister_delay + 20s + 6s + operator margin`, 26 s before
margin with the default (see [Readiness propagation before
shutdown](#readiness-propagation-before-shutdown)). Send one stop event only: a second one ends the
drain at once. Closing the console window starts the same drain, but Windows ends the process about
5 seconds after a close, so only what settles in that time is drained. `taskkill /F`, Task Scheduler
"End" and anything else that calls `TerminateProcess` end the process at once and do **not** drain.

**Select an explicit config path.** The default `/etc/busbar/config.yaml` is not a Windows path. Use
`-c C:\ProgramData\busbar\config.yaml` or set `BUSBAR_CONFIG`.

**`transport: stdio` MCP servers on Windows.**

- **`command:` must be absolute for the host platform** (a drive-qualified `C:\path\to\server.exe`
  or an absolute UNC path). Bare names and relative paths are refused; Busbar never selects the
  executable through a shell or `PATH`. A configured working directory must also be absolute.
- **The child's environment is cleared.** Busbar never hands its own environment (provider keys,
  store credentials, admin tokens) to a configured child; the child gets only the values named in
  `env:`. Windows programs often need `SystemRoot`/`windir`, `PATH`, `TEMP`/`TMP` or `APPDATA`:
  name the ones your child requires.
- Unix-domain socket targets are refused on Windows.

<a id="configuration-recovery-boundaries"></a>

## Backup and restore

Admin mutations persist in the configured Store; the Memory Store loses them on restart.
`config.locked: true` selects configuration managed outside runtime mutation. A failed persistence
operation is not a configuration update: keep ETag checks, and inspect the effective configuration
after recovery. Durable MCP task records survive in a shared persistent Store; MCP transport
sessions do not, so clients reconnect after a node restart.

### Backup set and order

A deployment is recoverable only from a complete, consistent set. Back up, in this order:

1. **Configuration.** `config.yaml`, the `config.yaml.1.5.5` backup if the upgrade left one, and the
   providers catalog.
2. **The Store dataset.** Use the backend's own consistent point-in-time backup, for example a
   PostgreSQL base backup with its WAL archive, a MySQL consistent snapshot, the SQLite online
   backup API, or a Valkey RDB snapshot. A copy of live database files taken while a node writes is
   not a backup. The Memory Store holds nothing across a restart and cannot be backed up.
3. **Signing material and at-rest keys**, by reference: record which secret source and key versions
   the configuration names; each secret source backs up its own keys.
4. **The exported audit stream.** No shipped `export:` plugin carries audit rows: the copy outside
   the Store is the one you capture yourself from the admin API (`GET /audit/stream`, or
   `GET /audit` and `GET /audit/range` read on a schedule) into storage you keep. Keep that copy's
   retention covering the Store backup point. It is the only record of what changed in the Store
   after the backup.
5. **Plugin packages and the release keys document** the deployment runs.

The restore witness (`BUSBAR_RESTORE_WITNESS`, see [restore detection](#restore-detection)) is not
part of the set. It is node-local evidence of how far the Store has been: never back it up with the
Store and never restore it, or it cannot see the restore.

Take items 2 and 4 from the same point in time. To restore, stop **every** node that can reach the
Store, restore in reverse order (packages and keys document, signing material, Store dataset,
configuration), then start the nodes. `POST /api/v1/admin/store-restore` does not restore; it always
refuses. Restore off-node with the backend's own tooling.

### Restoring from a backup: what it undoes and what to do next

A restore replaces the whole Store with the backup, so everything an administrator did after the
backup point is gone. A node started with a restore witness detects the restore (below); it cannot
tell how far back the backup went, so record the backup time yourself and treat every change after
it as lost.

<a id="restore-detection"></a>
**Restore detection.** Start every node with `BUSBAR_RESTORE_WITNESS` naming a file on that node's
own persistent disk, one file per node, for example
`BUSBAR_RESTORE_WITNESS=/var/lib/busbar/restore-witness`. The engine creates the file. It holds a
high-water mark: the Store dataset it watches, a random witness id, a sequence and the restore epoch
the node last saw. The engine writes the same sequence to the Store at start, at every node lease
renewal (every 3 seconds) and at a clean stop, the Store first and the file second, so the file is
never ahead of a Store that was not restored. At the next start, a Store whose mark is behind the
file, holds no mark for it, or holds an older restore epoch than the file was restored to an older
backup. The engine then:

- bumps the dataset's **restore epoch** once (the first node to start after the restore does it;
  the others adopt it) and records the Store second it was detected at;
- moves the configuration generation to at least `restore_epoch << 40` (1,099,511,627,776 for the
  first restore), so `config_generation` and the config ETag
  `"<deployment_id>.<config_generation>"` never repeat a value served before the restore;
- refuses, as already used, every replay claim (signed-request replay keys) whose window reaches back
  before the detection, and every hosted login state issued before it. A replay-protected request is
  refused for one replay window after the restore; a request signed after that is served;
- writes one `StoreRestore` record on the journal of the node that bumped the epoch and one
  `store.restored` row (severity `error`) to the admin audit, with `restore_epoch`, `detected_at`,
  `witnessed_seq`, `witnessed_epoch`, `stored_seq` and `stored_epoch`, and logs the restore at
  error level.

A restore is detected only against what the witness saw: a backup taken in the last 3 seconds
before a node stopped without a clean stop may not be. A witness of another dataset starts a new
baseline. A witness file that does not read refuses the start and names the path; deleting it
starts a new baseline, and a restore made before then is not detected. A witness that cannot be
written at start refuses the start; one that cannot be written later is logged and catches up at the
next renewal. If a running node finds the Store's mark is not the one it wrote, its lease renewal
fails: the Store was restored or changed beneath it. OAuth authorization-server rows (DPoP proof
ids, pushed request URIs, consent answers and authorization codes) and the plugin and keys-document
floors are not banded: they rewind with the Store, so rely on their short lifetimes and the steps
below.

**What a restore undoes.** Each of these returns to its state at the backup point:

- **Keys.** A key revoked after the backup is active again; a rotated key has its earlier
  credential again; a deleted key returns; a key minted after the backup does not exist.
- **Configuration.** Admin-API changes after the backup are gone. The configuration generation
  (in the config ETag and `GET /info` `config_generation`) comes from the Store. After a detected
  restore it jumps to the restore epoch's band and never repeats a value served before; without a
  witness the engine raises it by one at start, so it can be lower than the last value your tooling
  saw. Either way, read a fresh ETag after a restore.
- **Usage, ledger and budgets.** Spend and usage posted after the backup are gone, so an exhausted
  budget can show room again. Rate-card history added or amended after the backup is gone too.
- **Trust and floors.** Trust demotions and decisions, plugin version floors and the release-keys
  document floor recorded after the backup are gone, as are consumed replay claims and redeemed
  single-use tickets. With a witness, replay claims and login states that could have been spent
  before the restore are refused (above); without one, a credential consumed after the backup can
  be presented again until it expires.
- **The admin audit history.** The engine continues the chain from the last record in the Store,
  so the history ends at the backup point (a detected restore is marked by its `StoreRestore`
  record and `store.restored` row), and sequence numbers issued after the backup can be
  issued again for different records. Keep the audit export from before the restore apart from the
  one after it, and do not merge them by sequence number. The engine holds the most recent 1,000
  admin records in memory; the exported stream is the complete record.

**What to do after a restore**, before the engine admits traffic:

1. Note the backup time and the time you stopped the old engine. Every admin change between the two
   is lost.
2. List the admin changes made in that window from a record outside the Store: the Console's audit
   log if the engine is connected to a Console, otherwise the exported audit stream (item 4 of the
   [backup set](#backup-set-and-order)) and your own change records.
3. Re-apply every key revocation first, then deletions, then rotations, then the rest.
4. Rotate every credential that was revoked for cause, even after you re-revoke the key: it was
   usable between the restore and the re-revocation.
5. Compare `GET /info` `config_generation` and the effective configuration (`GET /config`) with what
   was last applied, and re-apply the missing changes using a fresh ETag.
6. Check budgets and usage for the lost window against your upstream invoices, and re-apply any
   budget or rate-card change made in it.
7. Load plugin packages and a keys document no older than the ones the deployment ran before the
   restore.

**What the Console tells you.** For an engine connected through the engine agent, the Console
compares the engine's admin history with its own record and raises a finding naming each lost key
change; use those findings as the list for step 3. For a directly connected engine it does not:
work through the checklist from your own records and the exported audit stream.

**What a restore cannot undo.** Requests already served stay served, and upstream charges already
made stay charged. A key that was active again after the restore may also have served requests that
no record shows.

## Troubleshooting

| Symptom | Where to look |
|---|---|
| `503` on every request | `/stats`: are all lanes in cooldown or carrying a `dead_reason`? Or `BUSBAR-2060` in the log: see [audit flusher stall](#audit-flusher-stall). |
| A lane tripped with a `billing` reason and a sticky cooldown | Upstream wallet/quota; the lane recovers on a successful probe once funded. Consider `health.mode: dead`. |
| A lane tripped with an `auth` reason and a sticky cooldown | Wrong or expired credential behind the provider's `api_key` reference. |
| A few `401`s from a lane with an OAuth-minted credential right after startup | The lane's first OAuth token is still being fetched in the background (at boot and on every reload). Clears within about a second; static-key lanes never have this window. |
| Group limit refusal | The message names the group, metric and window for a rate limit. A budget refusal follows the caller protocol: OpenAI returns 429 `insufficient_quota`, Gemini 429 `RESOURCE_EXHAUSTED`, Anthropic 400 `invalid_request_error`, Bedrock 400 `ServiceQuotaExceededException`, and Cohere 402. Check `GET /api/v1/admin/keys/{id}/usage`. |
| `403` from Busbar | The key's grants do not include the target (`allowed_pools` and the other `allowed_<term>` lists are deny-by-default), or its group is frozen. |
| Boot refused: "unset environment variable" | A `${VAR}` (possibly in a comment) is not exported. |
| Boot refused: "... referenced in config.yaml not found in providers.yaml" | A `config.yaml` provider name is not in the catalog. |
| Cross-protocol responses missing fields | The target protocol may not represent the field; cross-protocol responses are re-encoded. See [translation behavior and limits](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/protocols.md#what-lossless-means-here), or use a same-protocol backend when you need a provider-specific field. |
| High `busbar_failovers_total` for one lane | That backend is flapping; inspect its `busbar_upstream_failures_total` `disposition`. |
