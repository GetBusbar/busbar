# Operations

Running the Busbar process in production: its files and flags, shutdown and exit statuses, health
probes, several instances, the audit flusher, platforms, troubleshooting and backup and restore.

Other pages own the rest: [inbound TLS and mTLS](tls.md), [metrics and health endpoints](observability.md),
[the circuit breaker and active probing](circuit-breaker.md), [failover and pool exhaustion](failover.md),
[keys and the admin API](admin-api.md) and [self-serve keys](token-exchange.md).

## Process configuration

Busbar is a single native binary configured by two YAML files and environment
variables.

**Pointing Busbar at its files (flag-first, 1.6.0).** Two optional CLI flags name the input files;
each takes precedence over the env/config layer below it:

- `-c <path>` / `--config <path>` (also `--config=<path>`) — path to config.yaml.
  Precedence: **`-c`/`--config` flag > `BUSBAR_CONFIG` env > `/etc/busbar/config.yaml`** (default).
- `--providers <path>` (also `--providers=<path>`) — path to the provider catalog.
  Precedence: **`--providers` flag > `providers_file:` in config.yaml > `providers.yaml` next to the
  resolved config.yaml** (default).

When a flag actually overrides a lower layer the operator also set — a different `BUSBAR_CONFIG`, or a
`providers_file:` in config.yaml — Busbar logs a terse boot notice naming both, so an ignored value is
never silent.

| Env var | Default | Purpose |
|---|---|---|
| `BUSBAR_CONFIG` | `/etc/busbar/config.yaml` | Path to the deployment config. The bootstrap env var that locates config.yaml itself. Overridden by `-c`/`--config`. |
| Provider key vars | n/a | Named by each provider's `api_key: { env: ... }` reference (e.g. `ANTHROPIC_KEY`). |
| Token/secret vars | n/a | Anything referenced via `${VAR}` in either file (client tokens, admin token, …). |

Provider selection and upstream HTTP behaviour are configured in config.yaml (`providers_file:` or `--providers`, `outbound.http1_only`, `outbound.h2_prior_knowledge`), not by environment variables, and the worker count is not a setting (see below); see [the upgrade guide](migration-1.6.md#retired-environment-variables) for the variables an older deployment may still set.
`BUSBAR_CONFIG` and explicit secret environment references are read. `RUST_LOG` is not: the console
log filter is `log:` in config.yaml (reloadable) or `--log <filter>` for one run, and a set
`RUST_LOG` is named once at start as ignored (see [`log`](configuration.md#log)). A few further
variables are read for specific purposes and are not configuration inputs: `BUSBAR_DATA_DIR` (the
data directory the plugin registry uses when plugins are enabled), `BUSBAR_RECORD_BOOTSTRAP_RECEIPT`
(see [cold record bootstrap](operations/cold-record-bootstrap.md)) and `BUSBAR_INCREMENTAL_SCAN`
(opts the admission gate into its incremental-scan tenant). `BUSBAR_TIMING` only has an effect in a
binary built with the timing feature.

### Config mutability (`locked` + `overlay`)

The top-level `config:` block governs whether the admin API may change config at runtime. Changes
persist exclusively in the configured Store. A durable Store preserves hooks, groups, settings,
plugin version pins and named definitions across restart; an ephemeral Store loses them on restart.

```yaml
config:
  locked: false                 # false = mutable (admin API may change config); true = immutable
```

- **`locked: true`** is an immutable/GitOps deployment: admin-API config mutations are *refused* at
  runtime (edit config.yaml and `POST /config/reload` instead). The overlay is ignored.
- Mutable management requires the Store's atomic conditional-record capability. Every mutation
  persists before its config generation is published. Failed persistence refuses the mutation.
- A read-only config directory has no effect on Store persistence. `config.overlay` file/boolean
  selectors are refused by current configuration parsing. The one-time migrator removes the old
  selector and preserves `config.locked`; old file state is imported by the migration procedure.
  Serving does not read `BUSBAR_CONFIG_OVERLAY` or use files as fallback overlay state.
- The operator's base `store:` is the overlay anchor for the deployment. Boot validates the base
  inputs, initializes its connector with base transport settings, opens that Store and recovers the
  complete overlay before opening effective hooks, planes or exporters. The recovered destination
  and security policy, framer settings, pool settings and listener self-dial protection are finalized
  before those effective plugins open. Existing anchor connections retain custody throughout.
  An unavailable, incomplete,
  corrupt or newer Store overlay refuses recovery; `--config-only` explicitly ignores it (left
  untouched) and starts from base inputs without deleting Store records. It affects boot only: an
  admin reload, apply or config write afterwards re-merges the Store overlay and persists to it. `--validate` reads operator inputs only
  and never opens or probes a Store.
- Live reload retains the same anchor. A runtime `store` setting edit remains restart-to-apply for
  governance; at restart the effective governance Store may differ, but runtime config still lives
  in the base-config anchor. Changing the operator's base `store:` selects a different anchor at
  the next boot; move its state deliberately. There is no fallback when the old anchor is unavailable.
- Overlay generations use bounded immutable Store records and one atomic head change. That change
  retires the superseded generation; readers retry if their prior snapshot was retired. An unknown
  transaction retains its exact candidate and replay identity. After receipt retention expires,
  further mutation refuses until restart recovers the authoritative Store head. Crash-abandoned,
  never-published staging records are retained because their ownership cannot be inferred from an
  unreferenced key while another node may still be publishing it.
- A running generation pins the overlay head it recovered. Another node's update requires an
  explicit successful reload before this process can mutate config again; ordinary diagnostic reads
  cannot refresh that authority. A failed rebuild leaves the old generation serving and quarantined
  from further mutations when its Store head has changed.
- The anchor Store and secret modules needed to open it must satisfy the operator's base trust
  policy before their Store-owned version pins can be read. A plugin rollback that would make one
  of those bootstrap dependencies unavailable is refused before persisting its pin. Keep an
  admitted bootstrap version or deliberately change the base Store/trust/floor configuration first.
  Other plugin pins are recovered before the complete application's plugin validation.

**Worker threads and scaling.** Busbar's request path is CPU-bound (parse, translate, serialize), so
throughput scales with data-plane workers. The **data-plane worker count** is not a tokio pool size:
on unix, each worker is a **pinned single-threaded runtime with its own `SO_REUSEPORT` listener** on
the data port, and the kernel spreads accepted connections across them; the admin plane and
background tasks run on a separate small control-runtime thread. One worker on a one-core box is the
same design. The count is **one worker per CPU core the process may use**, and it is not a setting:
the operating system's answer (`available_parallelism`), which counts the process's CPU affinity and
cpuset and, on Linux, the container's CPU limit (the cgroup v1 or v2 bandwidth quota, `cpu.max`).
That gives linear scaling: ~9,750 req/s per core, sub-millisecond, to ~156k on 16 cores in our
[benchmark](https://getbusbar.com/performance). Each worker carries a thread stack and, on glibc, its
own malloc arena, so idle memory grows slowly with the count. For a **footprint-sensitive sidecar**,
give the container a CPU limit of 1 (or 2); on a **CPU-quota-limited pod** the count already follows
the limit; to cap a shared box, narrow the process's CPU affinity (`taskset`, a cpuset). The topology
is directly observable:
the workers show up as threads named `busbar-core-0` … `busbar-core-N-1`, and `ss -tlnp` / `netstat`
shows N listen sockets on the one data port.

**A worker held by a hung plugin stops taking connections.** A plane plugin is called directly on the
worker serving the request. If a plugin entry passes its watchdog ceiling, Busbar quarantines the
instance (`plugin_hung` in the log), but the call still holds that worker's thread. At the next
housekeeping tick (`advanced.usage_flush_interval_ms`) after that report, Busbar finds the worker that
is held (it is the one that cannot run a task Busbar hands every worker) and closes its listener
(`core_stopped` in the log, with the worker's index): it leaves the `SO_REUSEPORT` group and the kernel
sends new connections to the other workers; `ss -tlnp` shows one listen socket fewer on the data port.
Connections the kernel had already queued on that listener are **reset** (the client sees a connection
reset and may retry) unless `net.ipv4.tcp_migrate_req = 1` (Linux 5.14+), which moves them to another
worker's listener; set it on hosts where a reset at that moment is unacceptable. When the plugin call
returns, the worker runs again and rejoins with a new listener (`core_resumed`); nothing is needed from
the operator. A plugin call that never returns keeps that worker out until the process restarts; with
one worker there is no other listener to take its connections, so new connections queue in the kernel
until the call returns. This applies to the host's own data listener; a data door listening through a
carrier plugin stops and resumes admitting, but connections the carrier accepted meanwhile wait in the
carrier, unserved, until the worker resumes or the client gives up.

Startup is fail-loud: an unset `${VAR}`, an unknown provider reference, an unknown
protocol or auth mode, or an invalid `on_exhausted` action stops the process with a
diagnostic. A provider whose `api_key` reference does not resolve refuses boot
(`BUSBAR-8020`), and refuses an admin apply/reload the same way; declare `api_key: none`
for an upstream that takes no credential. `auth.chain: []` prints a loud open-relay warning.

The HTTP client uses a 300s request timeout and pools up to 8192 idle keep-alive connections per upstream host (`limits.pool_max_idle_per_host`).

### Validating configuration (`busbar --validate`)

`busbar --validate` runs the exact load → resolve → validate pipeline the gateway runs at boot,
then exits, **without** starting the server. It binds no port, writes nothing to disk, starts no
server tasks, and makes no network call to an upstream, so it is safe to run anywhere, including in CI and against a config
edited on a live host before you reload it. It does read the files your `file:` secret references
name, because it resolves those references rather than only checking their shape. It also runs plugin preflight: every plugin manifest is checked (signature and trust, conflicts, ABI and version floors), and authorized native grammar and check callbacks may run.

```sh
busbar --validate -c ./config.yaml --providers ./providers.yaml
# ok: config valid [...] 2 provider(s), 2 model(s), 1 pool(s)
#   note: 1 env var(s) referenced but unset here [...] required at runtime: BUSBAR_CLIENT_TOKEN
```

Two different mechanisms read the environment, and `--validate` treats them differently. Read both of
the middle bullets before you wire this into CI.

- **Exit `0`** = valid; **`1`** = errors (same diagnostics boot prints: invalid YAML, removed keys,
  dangling pool/lane references, malformed auth chains, cert-file and `base_url`/`path` SSRF violations).
  Use it as a CI gate: `busbar --validate && deploy`.
- **`${VAR}` interpolation is lenient, and needs no value.** A `${VAR}` token anywhere in
  `config.yaml` that is unset in your shell is reported in a `note:` ("required at runtime") rather
  than failing. (At real boot an unset `${VAR}` is still a hard error.)
- **`env:` and `file:` secret REFERENCES are resolved, and one that cannot resolve fails the run.**
  A secret reference is the `{ env: VAR }` / `{ file: /path }` form on `providers.*.api_key`,
  `tls.cert` / `tls.key` / `tls.client_ca` (and the `admin_tls` equivalents), `auth.signing_key`, and
  the operator-credential token. `--validate` reads each one and exits `1` naming the first
  that fails. So a CI job needs the same
  variables and files the deployment has, or a config whose references resolve in that environment.
  A reference served by a secret PLUGIN is not resolved here, since the plugin may not be loadable.
  Boot agrees: an unresolvable provider `api_key` reference refuses boot
  (`BUSBAR-8020`), including on admin apply. It checks *structure* and secret resolution, never upstream
  reachability.
- Honors `-c`/`--config`, `--providers`, `BUSBAR_CONFIG`, and `--config-only` exactly as boot does.
  Because it reuses the boot path, a passing `--validate` catches configuration and plugin-preflight problems before boot. It does not guarantee boot, plugin readiness or backend reachability.

### Inspecting the SSRF denylist (`busbar --print-metadata-blocklist`)

Provider `base_url` values are checked against a cloud-metadata denylist, so a compromised or
mistyped config cannot turn Busbar into a reader of your instance credentials. The list the running
binary actually enforces is the built-in set plus whatever you added under
`security.blocked_metadata_hosts`, which means it is not something you can read off the config file
alone. This flag prints it, one entry per line, and exits `0`, or exits `1` when boot would be refused for a reason that is not the config file itself:

```sh
busbar -c ./config.yaml --print-metadata-blocklist
```

- The built-in set always prints, so the flag works before a deployment is wired up.
- Your `security.blocked_metadata_hosts` entries are appended when the config path (`-c`/`--config`, else `BUSBAR_CONFIG`) reads and parses. If it parses but is invalid, the flag prints the built-in set alone and says so on stderr. A file that cannot be read is skipped silently, so check the path first.
- Every host printed here is refused for every outbound connection: there are no allow-overrides
  (BUSBAR-3136). See
  [the configuration reference](configuration.md#security).

## Shutdown and exit statuses

### Readiness propagation before shutdown

The first operator signal or an admin restart released by its asking unit immediately makes
`/readyz` return 503. `/livez` remains independent of this shutdown state. Existing listeners,
ordinary request handling and credential refresh continue for the boot-captured
`shutdown.deregister_delay` (default none, configurable `0s..300s`; set it to your load balancer's
health-check period times its failure threshold). At that fixed
deadline listeners begin draining and the full 20-second engine drain starts. Repeated operator
requests do not restart the allowance. Native writer renewal continues until retirement.

A persistence safety failure or natural end of serving skips propagation and starts draining.
A second OS signal skips propagation and permanently expires the drain clock. These safety
paths intentionally give up the ordinary propagation allowance.

Set supervisor grace to at least `deregister_delay + 20s + 6s + operator margin`. The default
therefore requires 31 seconds before margin; the Kubernetes example uses 40 seconds. Increase
both the allowance and grace if your endpoint/load-balancer propagation needs more time. The
allowance does not guarantee delivery through an arbitrarily slow external load balancer.

### Exit statuses

Busbar's exit status tells a supervisor whether a restart is safe:

| Status | Meaning | Operator action |
|---|---|---|
| 0 | Clean: the writer retired | none |
| 75 | Spend saved; open streams were cut; the writer was not retired | safe to restart |
| 70 | Spend not persisted (`unpersisted` or `in_doubt` non-empty at the cut) | investigate the stderr evidence before restarting; money-loss signal |
| 143 | Signalled before the listener came up | restart |

- **systemd:** set `SuccessExitStatus=75`, never 70, so a 70 exit stays a failure that alerts.
- **Kubernetes:** a 75 exit shows as `Error`, but the restart is safe. Alert on 70.
- **Grace period:** size it as described in
  [Readiness propagation before shutdown](#readiness-propagation-before-shutdown).

## Health & readiness

| Endpoint | Auth | Meaning |
|---|---|---|
| `GET /livez` | open | Process liveness; upstream/store readiness never triggers a restart. |
| `GET /readyz` | open | Serving readiness, including configured planes, lanes and durability admission. |
| `GET /healthz` | open | Existing observational response; use the separate probes above. |
| `GET /metrics` | virtual key | Prometheus exposition. Data listener: OPT-IN, mounted only when an `export:` instance of the Prometheus-exposition kind is configured (with its required `settings.buffer_seconds`; see that export plugin's own documentation); otherwise the path 404s like any other. The admin listener serves its own `/metrics` regardless (see below). Requires a valid key with a non-empty `auth.chain`, open under `chain: []`. Restrict at the network layer if unauthenticated scraping is needed. |
| `GET /stats` | virtual key | Per-lane health snapshot + pool membership, JSON. |

`/stats` returns, per lane: `model`, `provider`, `max_concurrent`, `inflight`, `free_slots`, `available` (free permits for a bounded lane,
or `"unbounded"`), `at_capacity` (`true` when a bounded lane is at its `max_concurrent`
limit and is therefore shedding/spilling rather than queueing), `availability`,
`recovery_hint_ms`, `breaker_state`, `ok`, `err`, `usable`, `dead`, `dead_reason`,
`client_fault`, `cooldown_remaining_s`, `streak`, and `budget`. It is the first place to look when a pool
is degraded.

`availability` renders the shared `classify` taxonomy, the same one routing dispatches on,
so `/stats` cannot drift from behaviour. It is `"available"` when the lane would admit a
request, or the reason it can't: `"breaker_open"`, `"at_capacity"`, `"dead"`,
`"budget_exhausted"`, `"probe_in_flight"`, or `"shedding"`. `recovery_hint_ms` is the honest
lower bound (ms) on when that lane could next serve (`null` when available or the reason has
no self-recovery, e.g. dead/budget). The breaker (`breaker_state`: `"closed"`/`"open"`/
`"half_open"`) and capacity (`at_capacity`) axes are exposed INDEPENDENTLY: a saturated Open
lane shows `breaker_state: "open"` AND `at_capacity: true`, so you can see why such a lane's
breaker never recovers (its recovery probe needs a dispatch it can never win), rather than the
signal being collapsed into one string.

## Running multiple instances (HA)

Busbar is **stateless** (apart from governance ledgers, see below), so the robust
production shape is **N instances behind a load balancer**, each configured
identically, each health-checked on `GET /readyz`. Any instance serves any request;
lose one and the LB routes around it. On Kubernetes this is `replicaCount` + the
Service/Ingress + a PodDisruptionBudget; on VMs it is N hosts behind an external LB
(nginx, HAProxy, or a cloud L4/L7 balancer) probing `/readyz`.

Three things are worth understanding before you scale out:

- **Circuit-breaker and target health are per-instance.** Each instance learns
  upstream health independently from its own traffic, on every plane: lanes, tool
  servers and agents alike. This is correct (a target that's dead for one instance is
  usually dead for all) and a new instance re-learns within seconds. Nothing is
  shared or needs sharing.
- **Session affinity is per-instance.** The `affinity` header pins a session to a lane
  *within one instance*. Across instances, an LB that spreads a client's requests will
  spread its affinity too. If you depend on affinity, enable **sticky sessions** at the
  LB (e.g. by the affinity header / a cookie) so a session lands on the same instance.
- **Governance state in `store: memory` is per-instance; enforcement is per-node either
  way.** The `store:` block is required in 1.6.0 (the first 1.6.0 boot of a 1.5.5 config inserts `store: {module: memory}`); `memory` is ephemeral RAM per instance. A cluster-shared
  store plugin genuinely shares keys and the token ledger across N nodes (but
  NOT the durable audit log - see below), and each node's write-behind flush ships
  ADDITIVE per-(model, tier) token deltas so the store converges on the true fleet
  totals - but the budget hard
  cap is still checked from each node's in-memory counters, so between flushes N nodes
  splitting traffic can admit up to ~N times a configured cap. For a strict single
  ceiling, run a single instance (scale vertically); the proxy path itself scales
  horizontally without this caveat.
- **The durable audit log takes exactly ONE writer.** Audit sequence numbers are
  allocated in-process, so two nodes sharing a store reach for the same numbers and
  overwrite each other's entries, breaking the hash chain the next boot verifies. A
  node that detects another writer logs an error and detaches its durable sink,
  continuing to audit to its in-memory ring (ephemeral) rather than corrupting
  the shared log. Point at most one node at a durable audit store; `GET /audit` is
  per-instance either way (it serves that node's in-memory ring, never the store).
- **The signing key (`auth.signing_key`) must be the SAME secret on every node.**
  It is fleet-shared: every node verifying the same virtual-key tokens must resolve
  the same ed25519 signing key. A token minted on one instance fails verification on
  another if they disagree, so point every node's `auth.signing_key` at the identical
  secret reference (never let each instance generate or resolve its own).

So: for a gateway without group limits, scale out freely behind an LB. With limits,
either accept the per-node cap semantics over a shared store, or keep enforcement on
one instance and scale the box, not the count.

### First start with several replicas

On an empty shared store, one replica performs the dataset's
first start while the others wait. A waiting process binds **no listener**, so `/healthz`
does not answer until it is admitted. It logs, on its first wait and every 10 s after:

```text
waiting on first start of this dataset by writer <id>: last change <n> s ago, takeover in <m> s if it stays unchanged. ...
```

It is admitted as soon as the owner publishes. If the owner's progress (its birth record,
writer row and, during a 1.5.5 import, core's import progress row) stays unchanged for the
stall window, 90 s plus 35 s per plane the owner already completed, one waiter takes the
first start over (logged as `BUSBAR-9014`) and finishes it.

The window lives in memory, so **killing a waiter early resets its wait**; if every replica
is killed early, a crashed first-start owner is never replaced. Give each replica a startup
budget of at least **200 + 105 x P seconds**, where P is the number of conditional-records
planes configured: on Kubernetes a `startupProbe` whose `failureThreshold x periodSeconds`
covers it (the README example ships 10 s x 100 = 1000 s, enough for P <= 7), or a
systemd/VM supervisor start timeout. Liveness and readiness probes start only after the
startup probe succeeds.

Only crashes, SIGKILL and hangs need this budget. A replica that refuses boot cleanly, or
receives SIGTERM/SIGINT (a probe kill or pod deletion, inside
`terminationGracePeriodSeconds`) while it owns the first start, retires its own writer on the
way out (`BUSBAR-9017`), and the next start takes over at once.

**The 1.5.5 upgrade boot.** The first boot of 1.6.0 over a 1.5.5 dataset adds M, all
migration time before the listener binds: each store's data step, any pre-admission check,
and the import of 1.5.5 records. M grows with the 1.5.5 audit and usage history; raise the
startup budget by M for that boot (measure it on a copy). A store's data step (and a
pre-admission check) is one transaction that a kill rolls back, so it restarts from zero:
the budget must cover each of them whole, or the upgrade never completes. Only the record
import resumes: a probe that fires during it sends SIGTERM, the owner hands over on exit, and
the next process resumes from the records left, so during the import a short budget slows the
upgrade and loses nothing.

## Audit flusher stall

Each request hands its audit line to its own core's outbox. One flusher commits every core's
lines to the store as a group, every `advanced.usage_flush_interval_ms` (see
[configuration.md](configuration.md#advancedwait_for_commit)).

**What you see when it cannot commit** (store unreachable, disk full, the journal's custody failed):

- At the first failed flush, one warning: `audit flusher could not commit; retrying each tick`,
  with the reason.
- Once the last good commit is older than 2 seconds: one error `BUSBAR-2060`
  (`durability-stalled`), "records have not been committed for longer than the stall limit".
  From then on, new billable requests are refused with the "durability unavailable" refusal (HTTP
  503) and are not run. Health checks still answer. Requests already admitted finish. Lines
  already handed over stay in memory and are retried on every tick. None are dropped.
- If the journal refuses to stage a line after accepting staging (its custody failed), that line is
  lost and `BUSBAR-2060` says so, with `reason=stage` and the count. Nothing from that flush is
  reported as committed.

**How to recover:** fix the store (free disk space, restore its reachability). No restart is
needed. At the next good commit the flusher logs `audit flusher committed again; durable service
resumed`, the refusal stops, and the lines it held are committed in their original order. If the
journal's custody itself failed (a `native journal custody failed` reason), restart the engine.
The restart writes its signed after-restart notice, which marks the interval in which records
can be missing.

## The operator credential

**No default admin credential ships.** Busbar has no built-in or fallback admin token. The `admin-tokens` module is configured with the SHA-256 digest of a token the operator generates, and refuses to open on a malformed digest or the digest of an empty token. The host only ever sees the digest, so it cannot measure the token's length: generate the token from at least 32 random bytes (see the [admin-tokens README](https://github.com/GetBusbar/busbar-auth-admin-tokens#config)) and keep it in an operator secret store.

**The operator credential is bound at process start.** A configuration reload (`POST /config/reload`, and every other rebuild of the running configuration) whose operator credential differs from the running one (the operator-backed `identity-providers` definition, its `settings: {sha256: …}` included), or that removes it, or adds one where the process started with none, is refused as a whole: nothing is changed, the running configuration keeps serving with the credential it started with, the refusal names the definition and says a restart is required, and an `auth.operator.refused` audit row records it. Neither the refusal nor the row carries the credential. To change the operator credential, edit `config.yaml` and restart; the boot audits the credential it accepts (`auth.operator.accepted`).

Minting, rotating and revoking keys is in the [Admin API reference](admin-api.md#keys); containing a
self-serve key (disable, revoke, delete) is in [token exchange](token-exchange.md#admin-actions-and-self-service).

## Running on 64-bit ARM — two builds, one release

From 1.6.0, every release ships **two** 64-bit ARM Linux artifacts (1.5.x shipped the default build only). They are the same code and the same
release pipeline; the only difference is the CPU generation they target:

| Build | ISA floor | Use it on | Binary asset | Container image |
| --- | --- | --- | --- | --- |
| Default | ARMv8.1+ | AWS Graviton, Ampere, Google Axion, NVIDIA Grace, Raspberry Pi 5, Apple Silicon under Linux — anything 2016+ | `busbar-aarch64-unknown-linux-gnu.tar.gz` | `getbusbar/busbar` (the multi-arch manifest's `linux/arm64` entry) |
| ARMv8.0 compat | ARMv8.0 | Raspberry Pi 4 / Pi 400 / CM4 and other Cortex-A72/A53-class boards | `busbar-aarch64-unknown-linux-gnu-armv8.0.tar.gz` | none: run the native archive |

**Why two:** ARMv8.1 added native atomic read-modify-write instructions (LSE). Built for the
ARMv8.0 baseline, every atomic operation compiles to a helper-function call instead — measured at
about 12% of self-time under concurrent load on an ARM server — so the default build raises its
floor to ARMv8.1 and gets the native instructions. A Docker multi-arch manifest cannot carry two
`linux/arm64` variants under one tag, so the image carries the default build only and no ARMv8.0
image is published (`release/release-targets.json` packages only the default `aarch64` binary into
`image-linux-arm64`). On an ARMv8.0 board, run the compat archive natively.

**Symptoms of the wrong choice:** the default build on an ARMv8.0 board dies immediately with
`SIGILL` / "illegal instruction" — switch to the `-armv8.0` artifact. The compat build on modern
hardware runs correctly but leaves atomic-heavy throughput on the table — switch to the default.
A running binary identifies itself: `busbar --build-info` prints `target-features=+lse` (default)
or `target-features=default` (compat).

Both artifacts are built by the same pipeline (PGO included), verified by the same per-artifact
contract, listed in the same release-key-signed `SHA256SUMS` (see [Verifying a busbar release](verify.md)),
and promoted in the same release step.

## Running on Windows

`x86_64-pc-windows-msvc` is a release target (`busbar-x86_64-pc-windows-msvc.zip`). The retained
1.6.0 development evidence below comes from an actual Windows host; it is not final release or
whole-workspace qualification. Account for these platform differences:

| Area | On unix | On Windows |
|---|---|---|
| **Operator-supplied config and secret files** (`config.yaml`, `file:` references) | Restrict access with file and directory permissions | Restrict access with filesystem ACLs; Unix mode bits do not apply. Runtime config overlays remain Store-owned, not a separate file in the config directory. |
| **Plugin staging** (`docs/plugins.md`) | Per-process staging dir `0700`, file `0600`; boot sweep removes staging left by a crashed prior process | Directory and file inherit the `%TEMP%` ACL — per-user in a default setup, but not the `0700` guarantee. The **boot sweep is a no-op**: it decides "is the prior pid dead" with `kill(pid, 0)`, which has no Windows implementation, so an abandoned staging directory accumulates per crash under `%TEMP%`. This costs disk, not integrity — a staged file is regenerated from the verified in-memory bytes on every load and is never trusted input. |
| **Durable write** (`fsync` of the holding directory after a rename) | The directory entry is fsynced, so a publish survives power loss | **Not performed** — a directory cannot be opened for `fsync` on Windows and `FlushFileBuffers` on a directory handle is not the same barrier. File CONTENTS are still fsynced before the rename on every platform, so a power loss can lose the *rename* (old file, or no file) but never yields a torn one. |
| **Orderly shutdown** | `SIGINT` and `SIGTERM` both drain in-flight requests | `SIGTERM` does not exist. Busbar handles `CTRL_C`, `CTRL_CLOSE` and `CTRL_SHUTDOWN`, which covers an interactive Ctrl+C, a closing console, `docker stop` on a Windows container, and machine shutdown. A `TerminateProcess` (Task Manager "End task", `taskkill /F`) is not interceptable by any process and does **not** drain. |
| **Data-plane topology** (1.6.0) | Thread-per-core: one pinned single-threaded runtime per usable CPU core, each with its own `SO_REUSEPORT` listener on the data port (threads `busbar-core-N`); admin + background on a control thread | **Classic single work-stealing tokio runtime** with one listener — `SO_REUSEPORT` load distribution has no Windows equivalent. This is a compile-time platform shape, not a knob; `worker_threads` sizes that one runtime's pool. Same behaviour as pre-1.6.0, so nothing to migrate. |

**Select an explicit config path on Windows.** The default `/etc/busbar/config.yaml` is not an
absolute Windows path. Use `-c C:\ProgramData\busbar\config.yaml` or set `BUSBAR_CONFIG` to that
location; the flag takes precedence. Restrict the file and directory ACLs — see the row above.

**`transport: stdio` MCP servers on Windows.** Configure the child explicitly:

- **`command:` must be absolute for the host platform.** The connector uses the platform's
  `Path::is_absolute` check, so a drive-qualified `C:\path\to\server.exe` or absolute UNC path
  is not refused merely for lacking a leading `/`. Bare names and relative paths remain refused;
  Busbar does not select the executable through a shell or `PATH`. A configured working directory
  must also be absolute.
- **The child's environment is cleared**, and on Windows that is a bigger deal than on unix. Busbar
  never hands its own environment to an operator-configured child (it holds provider keys, store
  credentials and admin tokens), so the child gets **only explicitly admitted environment values**,
  including resolved configured references. Windows applications may need `SystemRoot`/`windir`,
  `PATH`, `TEMP`/`TMP` or `APPDATA` for DLL loading, networking or interpreter support. **Name the
  values your child requires explicitly in `env:`**; Busbar does not inherit them wholesale.

**Scoped native Windows development proof, 2026-11-05.** On Windows Server 2022 with Rust 1.98
MSVC, six host-I/O cases passed: child binary-byte half-close and exit status, admitted environment
and working directory, child reap/handle invalidation, listener accept/rearm/live bytes, refused
connect wakeup, and explicit Unix-target refusal. The selected connector set passed 20 unique
cases (21 executions), with scoped connector clippy clean; the assembled default-schema compile
also passed on the earlier production overlay. These are retained interim source-bound results:
final combined-source qualification remains pending. They do not certify every stdio server,
interpreter, plugin-staging lifecycle or the final release. Windows Unix-domain socket targets
remain explicitly refused.

## Troubleshooting

| Symptom | Where to look |
|---|---|
| `503` on every request | `/stats`, are all lanes in cooldown or carrying a `dead_reason`? |
| A lane tripped with a `billing` reason and a sticky cooldown | Upstream wallet/quota; the lane recovers on a successful probe once funded. Consider `health.mode: dead`. |
| A lane tripped with an `auth` reason and a sticky cooldown | Wrong/expired credential behind the provider's `api_key` reference. |
| A few `401`s from a lane with an OAuth-minted credential right after startup | The lane's first OAuth token is still minting. Lanes whose credential is minted by an OAuth flow fetch an access token in the background at boot (and on every reload); for up to ~1s before it lands, the earliest calls return `401`. Clears itself within a second, no action needed. Static-key lanes (`bearer` / `api-key` / SigV4) never have this window. |
| `429` from Busbar itself | A group limit blocked. The body's `error.type` distinguishes the cause: `rate_limit_error` = requests/tokens/concurrent limit (the message names group + metric + window); `insufficient_quota` = a budget limit (Bedrock ingress signals over-budget as `400` instead). Check `GET /api/v1/admin/keys/{id}/usage`. |
| `403` from Busbar | The virtual key's `allowed_pools` doesn't include the target. |
| Startup panic: "unset environment variable" | A `${VAR}` (possibly in a comment) isn't exported. |
| Startup panic: "not found in providers.yaml" | A `config.yaml` provider name isn't in the catalog. |
| Cross-protocol responses missing fields | Check whether the target protocol represents the missing field. Cross-protocol responses are re-encoded, and fields without a target representation may be omitted or normalized. In the 1.6.0 development LLM plane, inspect the request diagnostics for dropped field paths. See [translation behavior and limits](https://github.com/GetBusbar/busbar-plane-llm/blob/main/docs/protocols.md#what-lossless-means-here); use a compatible same-protocol backend when you need a provider-specific field. |
| High `busbar_failovers_total` for one lane | That backend is flapping; inspect its `busbar_upstream_failures_total` `disposition`. |


## Listeners and health checks

| Route | Listener | Access and purpose |
| --- | --- | --- |
| `/api/v1/admin/*` | Separate administration listener, default `127.0.0.1:8081` | Configured admin authentication; exposed binds require mTLS unless explicitly waived |
| `/livez` | Root data and administration listeners | HTTP authentication exempt; listener TLS/mTLS still applies. Process dispatch only; independent of downstreams |
| `/readyz` | Root data and administration listeners | HTTP authentication exempt; listener TLS/mTLS still applies. Configured planes, usable lanes, governance custody and native journal admission must be ready |
| `/healthz` | Root data and administration listeners | Existing observational response, retained for compatibility |
| `/metrics`, `/metrics/hooks` | Administration listener (always); `/metrics` also on the data listener when a metrics export instance is configured | Admin listener: admin credential, `503 telemetry_disabled` when `telemetry.enabled` is false. Data listener: virtual key, see above |

An upstream outage can make `/readyz` or `/healthz` return 503 while the process is healthy. Use `/livez` for restart-triggering liveness and startup checks, and `/readyz` for readiness. Readiness is a side-effect-free snapshot of observed admission eligibility; it does not perform a remote-store probe. `/readyz` returns `200 ok` or `503 not ready`. A TCP probe of the data listener is independent of upstream health but proves only that the socket accepts a connection; it does not detect every application deadlock. `busbar --validate` checks configuration and plugin preflight, not the running process.

## Configuration recovery boundaries

Admin mutations persist through the configured Store. A read-only config directory does not prevent Store writes. Keep the base configuration, Store backup, signing material and required plugin packages together when planning recovery (see [backup set and order](#backup-set-and-order)). A failed persistence operation must not be treated as a successful configuration update; retain ETag/concurrency checks and inspect the effective configuration after recovery. Memory Store state is lost on restart. `config.locked: true` selects configuration managed outside runtime mutation; retired file-overlay settings are migration inputs only.

Durable MCP task records can be queried through a shared persistent Store. Legacy MCP transport sessions remain process-local: preserve session affinity and expect clients to reconnect after a node restart. Shared task storage does not make every live session portable.

### Backup set and order

A deployment is recoverable only from a complete, consistent set. Back up these items, in this
order:

1. **Configuration.** `config.yaml`, the stamped `config.yaml.1.5.5` if migration left one,
   and the providers catalog.
2. **The Store dataset.** Use the backend's own consistent point-in-time backup, for example a
   PostgreSQL base backup with its WAL archive, a MySQL consistent snapshot, the SQLite online
   backup API, or a Valkey RDB snapshot. A copy of live database files taken while a node
   writes is not a backup. The Memory Store holds nothing across a restart and cannot be
   backed up.
3. **Signing material and at-rest keys.** Back these up by reference: each secret source
   keeps its keys under its own backup, so record which secret source and key versions the
   configuration names.
4. **The exported audit stream.** Keep the audit export's own retention covering the Store
   backup point. It is the only record of what changed in the Store after the backup.
5. **Plugin packages and the release keys document** that the deployment runs.

Take items 2 and 4 from the same point in time. To restore, stop **every** node that can
reach the Store, restore in the reverse order (packages and keys document, signing material,
Store dataset, configuration), then start the nodes again.
`POST /api/v1/admin/store-restore` does not perform a restore; it always refuses. Restore
off-node with the backend's own tooling.

A restore returns every Store-held fact to the backup point. Key revocations, trust
demotions, principal transitions, plugin and keys-document floors, consumed replay claims and
redeemed single-use tickets recorded after the backup are lost, so a credential consumed after
the backup point can be presented again until it expires. Before admitting traffic
again, use the exported audit stream to re-apply every revocation, demotion and principal
transition made after the backup point, and load packages and a keys document no older than
the ones the deployment ran before the restore.

### Restoring from a backup: what it undoes and what to do next

The engine keeps its administrative state in the Store, and a restore replaces the whole Store
with the backup. Everything an administrator did after the backup point is gone. The engine
does not notice this. At start it reads what the Store holds and serves it. It does not compare
the Store with what it served before, and it does not refuse a Store that is older. Nothing
tells you that a restore went back further than you meant, so record the backup time yourself
and treat every change after it as lost.

**What a restore from a backup undoes.** Each of these returns to its state at the backup point:

- **Key changes.** A key revoked after the backup is active again. A key rotated after the
  backup has its earlier credential again. A key deleted after the backup returns. A key
  minted after the backup does not exist.
- **Configuration.** Configuration changes made through the admin API after the backup are
  gone. The configuration generation (the number in the config ETag and in `GET /info`
  `config_generation`) comes from the Store. At start the engine raises it by one from the
  Store's value, so after a restore it can be lower than the last value your tooling saw, and
  an ETag you held before the restore can name a different configuration afterwards. Do not
  trust a saved ETag across a restore.
- **Usage, ledger and budgets.** Spend and usage posted after the backup, and the budget
  totals that go with it, are gone. A budget that was exhausted after the backup point can
  show room again. Rate-card history entries added or amended after the backup are gone too.
- **Trust and floors.** Trust demotions and trust decisions, the plugin version floors and the
  release-keys document floor recorded after the backup are gone, as are consumed replay
  claims and redeemed single-use tickets (see the paragraph above).
- **The admin audit history.** The engine reads its admin audit history back from the Store at
  start and continues the same chain from the last record it finds. The history therefore ends
  at the backup point, and the changes made after it have no record in the restored Store. New
  records take the sequence numbers that follow the last restored record, so a sequence number
  the engine issued after the backup can be issued again for a different record. Keep the
  audit export from before the restore apart from the one after it, and do not merge them by
  sequence number. The engine holds at most 1,000 admin records in memory at a time (the
  most recent 1,000 records); the exported stream is the complete record.

**What to do after a restore.** Do this before the engine admits traffic:

1. Note the backup time and the time you stopped the old engine. Every admin change between
   the two is lost.
2. List the admin changes made in that window from a record outside the Store. If the engine
   is connected to a Console, use the Console's audit log. Otherwise use the exported audit
   stream (item 4 of the [backup set](#backup-set-and-order)) and your own change records.
3. Re-apply every key revocation first, then deletions, then rotations, then the rest. A key
   revoked for cause is active again until you do.
4. Rotate every credential that was revoked for cause, even after you re-revoke the key. It
   was usable between the restore and the re-revocation, so treat it as exposed.
5. Compare the configuration generation (`GET /info`, `config_generation`) and the effective
   configuration (`GET /config`) with what was last applied. Re-apply the missing changes
   using a fresh ETag read after the restore.
6. Check budgets and usage for the lost window against your upstream invoices, and re-apply
   any budget or rate-card change you made in it.
7. Load plugin packages and a keys document no older than the ones the deployment ran before
   the restore.

**What the Console tells you.** For an engine connected through the engine agent, the Console
compares the engine's admin history with its own record of it, and raises a finding that names
each key change that was lost. Use those findings as the list for step 3. For a directly
connected engine the Console does not do this yet. Work through the checklist by hand from
your own change records and the exported audit stream.

**What a restore cannot undo.** Requests the engine already served stay served, and charges
already made by upstream providers stay charged. The restored ledger does not contain them
unless they fell before the backup point. A key that was active again after the restore may
also have served requests that no record shows.
