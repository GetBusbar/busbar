# Upgrading Busbar

The one page for moving between Busbar versions: the rule every upgrade follows, then one section
per version step, newest first. Plugin authors have their own part of the 1.6.0 step.

## How every upgrade works

### A format is not a release

A config file says what shape it is with one whole number, `config_version`, the first key of
`config.yaml`. A file without it is format 0: the shape 1.5.x wrote. This release writes format 1.

A format is a number, never a release name. A release that changes no config shape keeps the
format of the release before it, so 1.6.0 and a later 1.6.x both write `config_version: 1` and
a file stamped 1 needs nothing from either. Only a release that renames, moves or removes a key,
changes a type, or changes a default raises the number. A new optional key does not.

### One migration run, one write

Any config inside the window (below) reaches this release in one `busbar-migrate` run. The
conversion runs one step per format, from the format the file has to the format this release
writes. The steps run in memory. `busbar-migrate` then makes one write: the finished file, with
the new `config_version` as its first key. The in-between formats are never written, so a file
two formats behind is converted to the same bytes it would have reached by stepping through each
release in turn.

If `busbar-migrate` stops before the write, the file on disk is still the one you had. Once
stamped, `busbar` reads the config as written and has nothing to convert. Starting `busbar`
directly on an unstamped 1.5.x config refuses with `BUSBAR-9007` and directs you to run
`busbar-migrate` first.

### What is kept, and how to go back

Before replacing the active configuration, 1.6.0 seals its original bytes in an authenticated,
versioned rollback envelope. It reopens the envelope and verifies those bytes before replacing
the source. The sibling filename still identifies the starting format.

| The start was | The kept copy is |
|---|---|
| unstamped, or a literal `config_version: 0` (format 0, 1.5.x) | `config.yaml.1.5.5` |
| stamped format N, for N of 1 or more | `config.yaml.vN` |

A stamped start is named for its format, not a release, because any release of that format may
have written it. Format 0 was written only by 1.5.x, so its copy keeps the 1.5.5 name whether or
not the file carries the stamp.

There are no down-steps. A newer release never converts a file back. To go back:

1. Stop every process of the newer release.
2. For a 1.5.5 starting configuration, follow [rolling back](#rolling-back) to restore it using the recovery key. For other starting formats, use the complete pre-upgrade snapshot.
3. Restore the store backup you took before the upgrade. The kept config does not undo a store's
   own conversion.
4. Start the older release.

Take the store backup before the first boot of the new release; see
[backup set and order](operations.md#backup-set-and-order). An older release that finds a newer
stamp refuses it (see the refusals below), and does not touch the file.

### Validate after migration

Run `busbar-migrate /path/to/config.yaml` first to stamp and convert a 1.5.5 config (it prints
each change as a warning line), then run `busbar --config /path/to/config.yaml --validate` to
verify the stamped config and plugin preflight without opening a store or dialing any network
endpoint. Calling `busbar --validate` on an unstamped 1.5.x config refuses with `BUSBAR-9007`
naming `busbar-migrate` and writes nothing.

```sh
export BUSBAR_MIGRATION_RECOVERY_KEY_FILE=/run/secrets/busbar-migration-key
busbar-migrate /deployment/config.yaml
busbar --config /deployment/config.yaml --validate
```

Read the change list like this:

- `` `a.b` moved to `c.d`: <why> ``: the value was moved as written to the new place.
- `` `a.b` removed: <why> ``: the key no longer exists; the reason says what replaced it.
- `` `a.b`: <what to know> ``: the entry is kept as written and the line says what you must do.
- A line with no path is a pass that rewrote several places at once; it says what it did.

A line never shows a value, so the list is safe to paste into a ticket.

### The window and the refusals

This release upgrades from format 0 (1.5.5) and every format after it. A config outside that is
refused before anything is written:

- **UNSUPPORTED**: the format is older than the window's floor. The text names both formats and
  the releases that wrote them, and gives the route: install the newest release that still reads
  your file, start it once so it upgrades the config and the store, then install this release.
  `nothing was written`. A config older than 1.5.5 gets the 1.5.5 route in the words operators
  already know: upgrade to 1.5.5 first, and back up every store before you do.
- **NEWER**: the file says `config_version: N` for an N above this release's format. A newer
  Busbar wrote it. Boot that release, or use its restore procedure and recovery key.

The window's floor is raised only by a decision at a minor release, and the release notes say so.

### Who converts what

| What | Who converts it | When |
|---|---|---|
| The keys core owns in `config.yaml` | `busbar-migrate`, by the steps above | when you run standalone `busbar-migrate` on an older `config_version` |
| A section a plugin has taken over (an adopted root) | core moves it, by the plugin's own declaration of where it goes and what its old words mean | inside the same step |
| A plugin's own settings block | the plugin, when it opens | every load path: startup, reload and admin install |
| A store's tables and data | the store plugin, when it opens | on every open, before core hands it records |
| Core's own records (keys, ledger, usage, audit) | core, through the opened store | the first 1.6.0 boot after `busbar-migrate` stamps the config |

A plugin converts itself even when the engine is not upgraded: install a newer plugin under an
unchanged Busbar and it converts its own settings on its next open. Core then writes the plugin's
converted settings back into `config.yaml` through the same writer, and `config_version` does not
move. A plugin that finds settings newer than it knows refuses that instance and writes nothing.

A section from 1.5.5 that no installed plugin adopts is never dropped. The plan names it, says it
is kept as written, and says to install the plugin that adopts it. Until you do, the boot refuses
the section as unknown.

### A stamp never skips a store's own check

`config_version` says only that core's own keys were converted. A stamped config still goes
through each store's own format check on every open, and through core's record-format check. Do
not add or edit a stamp to get past a conversion: the store still refuses, and the config is then
wrong for the keys it did not convert.

### Reach is kept, consent is never invented

Where a newer format denies by default, the upgrade writes the reach you had, explicitly, and
warns: for example a wildcard where the old release allowed everything. It never widens what a
key, role or hook could reach. It never writes a plaintext acceptance, a trust grant or a
private-network allowance you did not hold. Review every `migration:` warning that mentions a
wildcard after an upgrade, and narrow it on purpose.

## 1.5.5 to 1.6.0

**On an older version? [Upgrade to 1.5.5](#older-releases-to-155) first**, and run it once
so its own data conversions finish.

1.6.0 uses a new plugin ABI and Store-backed administrative configuration. One-time 1.5.5 ->
1.6.0 configuration migration and rollback are handled by the standalone `busbar-migrate` binary
(`busbar-migrate <config.yaml>` and `busbar-migrate --restore <config.yaml>`). Starting `busbar`
directly on an unstamped 1.5.x config refuses with `BUSBAR-9007` and directs you to run
`busbar-migrate` first. Each Store implementation owns its database schema and data migration
during initialization; core does not convert a backend's physical schema. Keep the original files
and a complete Store backup until you have verified the upgrade.

### Where 1.6.0 is published

- **Engine image:** `registry.getbusbar.com/busbar/engine:1.6.0` or the same image on Docker Hub.
  Both carry one signed digest, so pin the digest if you mirror either.
- **Verify before you roll out:** the release evidence includes a signed SLSA Verification Summary
  Attestation (`SLSA_BUILD_LEVEL_2`). See [verify](verify.md).
- **Standalone migrator (`busbar-migrate`):** download `busbar-migrate` for your platform from
  [Downloads](https://getbusbar.com/download/#migrate) and verify the release files (see
  [verify](verify.md)). It upgrades 1.5.5 configurations in place (`busbar-migrate <config.yaml>`)
  and rolls back (`busbar-migrate --restore <config.yaml>`) without linking migration code into
  the runtime `busbar` binary.

### Before you start

- Leaving 1.4.x or older? Upgrade to 1.5.5 first ([Upgrade to 1.5.5](#older-releases-to-155)), then start
  1.6.0 on the result. A pre-1.5 config started directly on 1.6.0 is refused with an error that names
  that path.
- Get 1.6.0 builds of every external kind implementation you use: stores, authentication,
  secret sources, hooks, exports, planes and transports. A native library built for 1.5.5
  cannot be reused. Third-party authors must rebuild against the
  [1.6.0 SDK](#plugin-authors-rebuild-against-the-160-sdk).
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
- Before running `busbar-migrate`, mount a file containing 32 raw random bytes outside the configuration directory that holds `config.yaml` (and keep it out of the directories holding any 1.5.5 overlay and providers catalog as well). `busbar-migrate` refuses a recovery key located inside the canonical configuration directory before sealing or writing anything. `busbar-migrate --restore` applies the same check. Set `BUSBAR_MIGRATION_RECOVERY_KEY_FILE` in the migrating process to its absolute path, for example `/run/secrets/busbar-migration-key`. Keep the key under separate custody from the configuration and backup.
- Make the configuration directory writable while running `busbar-migrate`. Migration replaces files by
  rename and keeps backups beside them. A read-only ConfigMap or a single-file mount cannot
  support that operation: migrate with the directory mounted writable, then restore the
  intended read-only mounting arrangement.

### Upgrade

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
4. Run the standalone `busbar-migrate` binary against your 1.5.5 `config.yaml` (with
   `BUSBAR_MIGRATION_RECOVERY_KEY_FILE` set). Starting `busbar` 1.6.0 directly on an
   unstamped 1.5.x config refuses with `BUSBAR-9007` and directs you to run `busbar-migrate`
   first. Do not add `--config-only` to bypass an old overlay that still needs folding.
   For an unstamped config, do not use `--providers`: set `providers_file:` in the document.
5. Read the migration reports and refusals from `busbar-migrate`, then validate and start
   1.6.0 onto the stamped configuration with the deployment's secret sources and working
   directory.
6. Check readiness, sign-in and administrative access, normal requests and failover,
   Store recovery, export delivery and usage figures. Review every migration warning,
   particularly the wildcard role bindings described below. Remove retired launch variables
   once their intended settings are represented in configuration.

Use the standalone migrator and installed executable with the deployment's actual paths and environment:

```sh
export BUSBAR_MIGRATION_RECOVERY_KEY_FILE=/run/secrets/busbar-migration-key
busbar-migrate /deployment/config.yaml
busbar --config /deployment/config.yaml --validate
busbar --config /deployment/config.yaml
```

Validation checks configuration and plugin preflight; it does not prove backend reachability
or serving readiness. After startup, check `GET /readyz` on the configured listener and verify
the application flows above. `GET /livez` reports liveness; `GET /healthz` is observational.
Listener TLS and mTLS still apply. See [health and readiness](operations.md#health--readiness).

The encrypted original config is retained as `<config>.1.5.5`; the accepted config is stamped
`config_version: 1`. A matching stamp skips the one-shot file migration. A format newer than
the executable supports is refused. The config stamp does not skip a Store's own initialization
or data-version checks. Do not add a stamp yourself to bypass migration.

**A startup refusal does not mean the Store is unchanged.** Planning refusals happen before
instances open, but a later failure can follow a Store data conversion or an overlay guard
write. Fix the reported prerequisite and retry 1.6.0. Do not restart 1.5.5 against that Store.
If a backup or generated catalog already exists with different bytes, preserve it and
investigate the conflict; do not overwrite it to force the upgrade through.

#### Shared datasets with a changing core record format

1.6.0 writes core record format 1 and has no record-format step: 1.5.5 data enters by import.
A dataset written by one of the 1.6.0 pre-release builds is refused at startup before any
write (store format admission refused); recreate it and import the 1.5.5 data, or run the
development build that wrote it. A dataset at a format newer than the executable supports is
refused (NEWER) before any write.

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

### Rolling back

Stop every 1.6.0 process. You can restore the complete pre-upgrade configuration snapshot.
To recover the configuration from the upgrade-created sibling instead,
mount the original recovery key and run the 1.6.0 restore command against the configuration
path. For example, with the deployment mounted at `/etc/busbar`:

```sh
export BUSBAR_MIGRATION_RECOVERY_KEY_FILE=/run/secrets/busbar-migration-key
busbar-migrate --restore /etc/busbar/config.yaml
```

The gateway refuses `busbar --restore` with `BUSBAR-9102` and directs you to the standalone tool.
A successful restore writes the exact original configuration bytes at the configured path.
When the upgrade folded a mutable overlay, the same command authenticates its backup and
restores the overlay to its original path. A missing or incorrect key prevents recovery from the envelope.
Keep the backup and current configuration intact while recovering the correct key.

Restore the matching pre-upgrade Store snapshot, providers catalog, external credential files
and old launch settings before starting 1.5.5.

Changes made after the upgrade are not carried back; this
includes key revocations and trust demotions made under 1.6.0, which must be re-applied (see
[backup set and order](operations.md#backup-set-and-order) and
[restoring from a backup](operations.md#restoring-from-a-backup-what-it-undoes-and-what-to-do-next)).

Keep the encrypted overlay backup at `<overlay>.1.5.5` and its authenticated index at
`<config>.1.5.5.overlay-index`. The index records the original overlay location. Leave the
`busbar-1.6-folded` guard and any `<overlay>.busbar-folding` file in place for
`busbar-migrate --restore`. If restore reports conflicting files, stop all writers and recover
the complete pre-upgrade snapshot before starting 1.5.5.

A node refuses an amendment record whose class it does not know: the record, and everything
that links after it, is set aside and named in the restart findings as
[BUSBAR-2059](errors/1.6/BUSBAR-2059.md). In a rolling upgrade within 1.6 that is a record a
newer release wrote, and upgrading the node clears it; when every node runs the same release,
treat it as tampering.

Fleet cap records are new in 1.6.0: 1.5.5 writes none and reads none. 1.6.0 keeps each unit's
granted count in the record under the unit's name (record version 1). Development builds of 1.6.0
kept their fleet cap records elsewhere and in other formats; this release never reads one as its
own, and a store holding any fleet cap record from a development build is refused at boot as
[BUSBAR-9029](errors/1.6/BUSBAR-9029.md).

### Configuration and persistence

#### The old overlay moves into the Store

1.5.5's file overlay held administrative changes. During standalone `busbar-migrate`, its
effective contents are folded into `config.yaml`; subsequent administrative changes use the
configured Store. `config.overlay` is retired; `config.locked` remains the switch for an immutable
deployment. See [overlay migration](#155-deployments-that-used-a-configuration-overlay).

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

1.6.0 checks the overlay only during standalone `busbar-migrate`. A stamped boot does not read that old overlay file or its environment selector. The CLI option
`--safe-mode` and `--ignore-overlay` are removed; each returns a usage error naming `--config-only`. After migration, `--config-only` boots
from the base configuration alone and leaves the **Store** overlay untouched; boot without it
to apply the stored configuration again.

#### A store-less 1.5.5 configuration gets the Store it ran on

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

#### A container started with no mounted configuration

`docker run` with nothing mounted over `/etc/busbar/config.yaml` runs the image's own file, so there is
nothing to migrate. The 1.6.0 image keeps the 1.5.5 image's one pool (`default`) and its open data plane.
One launch input changes: the operator credential is now a digest. Replace `-e BUSBAR_ADMIN_TOKEN` with
the SHA-256 of the same token, or the container stops at start naming `BUSBAR_ADMIN_TOKEN_SHA256`:

```sh
export BUSBAR_ADMIN_TOKEN_SHA256=$(printf %s "$BUSBAR_ADMIN_TOKEN" | openssl dgst -sha256 -r | cut -d' ' -f1)
docker run -d -p 127.0.0.1:8080:8080 -e ANTHROPIC_KEY -e BUSBAR_ADMIN_TOKEN_SHA256 getbusbar/busbar:1.6.0
```

Clients keep sending the token itself. A container with its own mounted `config.yaml` is migrated like any
other deployment: the image holds no migrator and a single-file mount cannot be migrated in place, so run
`busbar-migrate` on the host against the directory that holds the file, then start the new image on it.

#### Environment inputs

A 1.5.5 launcher still starts. Boot and `--validate` say one `BUSBAR-3029` line for each retired
variable in the table that is set, before configuration migration or validation, never echoing its
value, and go on as the table says. Move the values into configuration and remove the variables
from the launcher when convenient. An empty `BUSBAR_PROVIDERS` counts as unset.

| Retired variable | What 1.6 does with it | Current configuration |
|---|---|---|
| `BUSBAR_PROVIDERS` | read as the catalog path, as 1.5.5 did, unless `--providers` names one | `providers_file:` or `--providers` |
| `BUSBAR_WORKER_THREADS` | chooses the data worker count, as 1.5.5 did: it wins over the key | `advanced.worker_threads` |
| `TOKIO_WORKER_THREADS` | chooses the data worker count when the key is unset, as 1.5.5 did | `advanced.worker_threads` |
| `BUSBAR_UPSTREAM_HTTP1_ONLY` | not read: the HTTP transport chooses the protocol | none in this release |
| `BUSBAR_UPSTREAM_H2_PRIOR_KNOWLEDGE` | not read: the HTTP transport chooses the protocol | none in this release |

The data worker count is chosen as in 1.5.5: `BUSBAR_WORKER_THREADS`, then `advanced.worker_threads`
(1 or more; at most 128 run, as in 1.5.5), then `TOKIO_WORKER_THREADS`; a variable that is not a positive integer is said once
and the next source decides. With none of them, 1.6.0 runs one data worker per CPU core the process
may use (its CPU affinity and container CPU limit).

`BUSBAR_CONFIG_OVERLAY` is read only during standalone `busbar-migrate`, to select the old overlay
file (see [the old overlay moves into the Store](#the-old-overlay-moves-into-the-store)); it has
no serving equivalent and no `BUSBAR-3029` line.

The 1.6.0 container no longer sets `BUSBAR_PROVIDERS`. Put `providers.yaml` beside the selected
config or name it with `providers_file:`. `BUSBAR_CONFIG` and `-c`/`--config` still select the
config; explicit `{ env: NAME }` secret references still resolve environment values.
`RUST_LOG` is no longer read: set the console log filter with `log:` in config.yaml (reloadable)
or `--log <filter>` for one run; a set `RUST_LOG` is named once at start as ignored, and the
upgrade report says the same. `BUSBAR_DATA_DIR` is still
used for registry data; it does not restore the retired journal.

#### A configuration with no `auth:` block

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
On such an open relay a request carrying an `Authorization` header that no reader of its listener reads is no
longer refused for that header: nothing there judges it, so it is the caller's own (the 1.5.5 passthrough recipe
carries the caller's provider key there).

#### Grants and hooks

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

In 1.5.5 an omitted `allowed_pools` meant all pools; in 1.6.0 it means none. The migrator writes
`["*"]` wherever 1.5.5 meant all, so no reach changes. The 1.5.5 shipped sample carried the comment
`# allowed_pools omitted = ALL pools`, which is false in 1.6.0; the migrator rewrites that one
phrase, inside a comment only, to `allowed_pools omitted = NO pools (write ["*"] for all)`. Every
other comment is yours and is kept byte for byte, including one that words the same idea
differently.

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

A hook with no `kind:` was a gate in 1.5.5 and is an observing tap in 1.6.0. The upgrade writes `kind: gate` on each
one, and `phase: [request]` on each gate that does not name `request`, which is where a 1.5.5 gate always decided, so it
keeps blocking what it blocked. One report line names each hook it changed. A gate that states no `on_error` now refuses
the request (503) when it fails, where 1.5.5 let it through; the report says so, and `on_error: nothing` keeps the old way.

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

#### Recoverable credentials and literal secrets

A Store containing recoverable 1.5.5 credentials, such as SigV4 secret keys, requires a resolved
`auth.signing_key` before conversion. 1.6.0 seals those credentials under a key derived from
that signing key. Preserve the existing key and use the same key on every node sharing the
Store. If none is configured, follow the startup refusal to create a protected key file and
reference it with `auth.signing_key: { file: /absolute/signing.key }`, then retry 1.6.0. Keep
the key with the deployment's protected backups; replacing it prevents recovery of credentials
sealed under the previous key.

#### Conversion and canonical settings

An unstamped configuration is converted once by standalone `busbar-migrate <config.yaml>`, which
seals the original `<config>.1.5.5` rollback copy and stamps `config_version: 1`. Booting `busbar`
directly on an unstamped configuration refuses with `BUSBAR-9007` and writes nothing.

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

When an instance lifts a literal credential out of its settings, `busbar-migrate` encrypts
the value in a `.busbar-sealed` file beside the configuration.
The file is created with mode `0600` on Unix. The converted settings refer to its absolute path.
Keep the file at that path and mount the same external 32-byte recovery key on every restart.
Set `BUSBAR_MIGRATION_RECOVERY_KEY_FILE` to the path of that key. The runtime authenticates the
credential before returning it to the instance. Existing references to externally provisioned
secrets continue to use their configured provider.

#### Transport security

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
as a local Ollama or vLLM. `busbar-migrate` writes provider-level
`insecure_transport: { accept: [plaintext], reason: "served without TLS by 1.5.5, carried by the 1.6.0 upgrade" }`
where applicable, and subsequent boots record `config.insecure_transport_accepted` audit rows for
the accepted plaintext settings. Serve the provider over `https://` and remove the acceptance when
you can. Nothing is written for an `https://` provider, into a providers catalog, or where you
already wrote `insecure_transport`. A provider sent a credential (an `api_key` other than `none`) at a
host that is not loopback is not carried: 1.6.0 never sends a credential in clear off loopback
(such a dial is refused, BUSBAR-5051), so the upgrade reports it (BUSBAR-3160) with the two fixes, `https://` or
`api_key: none`. A plaintext provider that no installed plane declares it dials is also reported
(BUSBAR-3160) with nothing written. A provider whose token endpoint (`token_url`) is `http://` on loopback gets
the same carried acceptance on its own outbound binding (one BUSBAR-3162 line); a plaintext
`token_url` on any other host is reported (BUSBAR-3160) and nothing is written.
Add any acceptance of your own after stopping 1.5.5, which does not understand the field. Store DSN details and
implementation-specific error codes belong to the selected kind's own documentation; do not
assume a code emitted by one implementation applies to another.

#### Listeners without TLS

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

Each one is reported as a BUSBAR-3172 warning by `busbar-migrate`, and subsequent boots record
`config.insecure_transport_accepted` audit rows for the accepted plaintext listeners. Nothing is
written for a listener with TLS (a 1.5.5 overlay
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

### HTTP endpoints and spend refusals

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

### Administrative clients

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

`POST /restart` answers `{restarting, note}`; `supervisor_detected` is removed.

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

#### Operator credential

The operator (admin) credential is the SHA-256 of the admin token, on its `identity-providers`
definition:

```yaml
identity-providers:
  admin-tokens: { module: admin-tokens, settings: { sha256: "<64 lower-case hex>" } }
auth:
  admin_auth: [admin-tokens]
```

`busbar-migrate` writes this digest in place of a 1.5.5 `token:` reference. A `token:` written
on the definition in 1.6.0 is refused with the same replacement. `admin_auth: []` is refused at
boot; delete it and give the operator credential its settings as above (the boot refusal shows how
to compute the digest, for example `printf %s "$TOKEN" | openssl dgst -sha256 -r | cut -d' ' -f1`).

### Usage and rate cards

A 1.6.0 rate card entry prices every unit under `units: {<unit>: <rate>}` and has no other key:
the four 1.5.5 per-token fields are not read, and an entry that still carries one is refused at
boot, on reload and on every apply, naming the field and this upgrade. `busbar-migrate`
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

Some counts differ from 1.5.5 for the same traffic. No rate conversion can make them equal, so
review them:

- Gemini tool-use prompt tokens. 1.5.5 counted input as `promptTokenCount -
  cachedContentTokenCount` and never read `toolUsePromptTokenCount`. 1.6.0 counts input the same
  way. It meters the tool-use prompt tokens as their own unit,
  `tool_use_prompt_tokens`. The unit is always recorded and can be limited and
  budgeted by count. A rate card may leave it unpriced, and it then costs nothing. A Gemini lane
  therefore bills what 1.5.5 billed until you price the unit, which you do with
  `pools.rate_card.<lane>.units.tool_use_prompt_tokens: "<rate>"`. Unproven: whether Google bills
  these tokens. Google's API reference says only "Number of tokens present in tool-use prompt(s)".
  Its pricing page says that context retrieved by Grounding with Google Search "is not charged as
  input tokens". To settle it, compare a Cloud Billing export line for a grounded request with that
  request's `usageMetadata`. If your invoice bills these tokens, price the unit at your input rate.
- Gemini transcriptions (`generateContent` with inline audio). 1.5.5 metered one only when it was
  translated for another dialect's caller, counting the whole `promptTokenCount` (cached tokens
  included) as input and `candidatesTokenCount` as output; a Gemini caller on a Gemini upstream
  was not metered at all. 1.6.0 meters every Gemini transcription the way it meters a Gemini chat
  turn: input is `promptTokenCount - cachedContentTokenCount`, the cached tokens are cache read,
  output adds `thoughtsTokenCount`, and `tool_use_prompt_tokens` and `unitemized_tokens` are
  recorded and cost nothing until you price them. Expect more recorded spend where the model
  thinks and less on cached prompts.
- Gemini `unitemized_tokens`: the part of Google's stated `totalTokenCount` that the itemized
  counts do not reach. 1.5.5 ignored it. 1.6.0 records it and logs a WARN; it costs nothing until
  you price `pools.rate_card.<lane>.units.unitemized_tokens`.
- Cohere chat input and output. 1.5.5 counted the raw `tokens` input and output. 1.6.0 counts
  `billed_units`, which is what Cohere invoices (docs.cohere.com/reference/chat: "The number of
  billed input tokens"). Responses without `billed_units` are counted as before. A Cohere lane's
  metered tokens can therefore differ from 1.5.5 by the gap between Cohere's raw and billed counts.
  Unproven: the size and sign of that gap. Cohere's docs do not say which count is larger on which
  traffic. A recorded response that carries both objects would settle it.
- Cohere chat `search_units`. 1.5.5 read `billed_units.search_units` on embed and rerank only.
  1.6.0 also ledgers it on chat when Cohere reports it. The upgrade writes the unit at 0, so the
  bill is unchanged until you price it.
- Cohere chat `classifications`. 1.5.5 never read `billed_units.classifications`. 1.6.0 counts it
  on chat as its own unit, `classifications`. It costs nothing until you price it
  with `pools.rate_card.<lane>.units.classifications: "<rate>"`, and a rate card needs no line for
  it.

The rate cards the upgrade converts are the ones 1.5.5 kept: `rate_card:` in config.yaml and the
`root.rate_card` that admin-API changes wrote to the 1.5.5 overlay file, which the upgrade folds
into config.yaml first. A 1.5.5 Store holds no rate card or rate history, so there is no Store
data to convert. A Store or configuration written by one of the 1.6.0 pre-release builds is not a
supported upgrade source: its rate cards and rate history are not converted. Start from the 1.5.5
deployment, or rewrite the card in the `units:` form by hand on a fresh Store.

Rate-card changes price subsequent usage; they do not reprice booked usage. Corrections use
`POST /api/v1/admin/ledger/amend-rate-history`. Money is the ledger's counts x the rate card,
computed on every read, so nothing is sealed. The ledger reads under `/api/v1/admin/ledger/` say
so: `totals` serves one row per key's all-time bucket; `checkpoints` is always empty, `migration`
always answers `migrated: false` with a null `marker`, and `reconciliation` always answers an
empty `discrepancies`, with `holds` false exactly when `refused` names a key the rate card refused
to price. `GET /api/v1/admin/ledger/rate-history` reads the dated card history back, one row per
entry, as the store holds it. A plugin's ledger thing no `pricing` entry prices is posted and
recorded, and bills nothing: it never makes a usage, budget or ledger read refuse (see
[`pricing`](configuration.md#pricing)). Prices are abstract cost
units; do not add a currency field. See [the admin API](admin-api.md).

Card history follows the Store's durability. An ephemeral Store loses it on restart. Do not
rely on the retired host journal for rate-card recovery.

#### Streams plane: Gemini Live counts outside the token classes

1.5.5 had no streams plane. There is no 1.5.5 rate card to convert for it, and no 1.5.5 Gemini
Live bill to match. A `streams.rate_card` is written fresh on 1.6.0.

The streams plane reports every Gemini Live `usageMetadata` count exactly as Google stated it.
It never takes the larger of two related counts, and it never invents a count Google did not
state. Two of those counts are not token classes:

- `tool_use_prompt_tokens`: Gemini Live's `toolUsePromptTokenCount`, the server-side tool-use
  prompt tokens Google reports beside the prompt. The llm plane ledgers Gemini's count under the
  same name. These tokens are never counted as `text_tokens_in` or as any other input class.
- `unitemized_tokens`: the part of Gemini Live's stated `totalTokenCount` that the itemized counts
  (prompt, response with thinking, and tool-use prompt) do not reach. It is never assigned to
  input or output.

Both classes are always recorded and can be limited and budgeted by count. Neither counts toward
the `tokens` sum. Like every declared unit, an unpriced one is recorded, billed nothing and
never refuses a configuration:

- A `streams.rate_card` lane that leaves `tool_use_prompt_tokens` out prices it at nothing. To
  charge it, write it by name:
  `streams.rate_card.<lane>.units.tool_use_prompt_tokens: <rate>`.
- A lane that leaves `unitemized_tokens` out prices it at nothing too. The llm plane declares the
  same name the same way. To charge it, add
  `streams.rate_card.<lane>.units.unitemized_tokens: <rate>` (for example your text input rate,
  or `0` to leave it free on purpose).

Some Gemini Live reports cannot be counted as Google stated them. The OpenAI Realtime reader
applies the same rules:

- a cached count (`cachedContentTokenCount` or `cacheTokensDetails`) with no prompt count, or one
  above the prompt count;
- a cached row above the prompt row of the same modality;
- cache rows that add up to more than `cachedContentTokenCount`;
- breakdown rows (every row, text and unspecified rows included) that add up to more than
  `promptTokenCount` or `responseTokenCount`, or a response audio row above `responseTokenCount`;
- a stated total below the itemized counts.

Any of these reports is unreadable. Nothing
is stated for it (it is never read as an input of 0, and text is never zeroed to make room), and
the session states one `USAGE_UNREAD` record, which core counts.

Unproven: whether Google bills tool-use prompt tokens on Live sessions, and at which rate. Google's
reference describes them only as tokens "present in tool-use prompt(s)". You can settle this by
comparing a Cloud Billing export line for a Live session that used tools with that session's
`usageMetadata`. If your invoice bills them, price `tool_use_prompt_tokens` at your text input
rate.

A deployment that ran one of the 1.6.0 pre-release builds saw these counts land in other classes.
Tool-use tokens went to `text_tokens_in` (or to the modality the tool-use breakdown named). An
unitemized remainder went to input, or to output when only the prompt was reported. Where a count
and its breakdown disagreed, the larger was billed. Data written by those pre-release builds is not
a supported upgrade source (see above). Booked usage is not repriced.

### Store data upgrade

Each Store upgrades a 1.5.5 dataset into the current format on the first 1.6.0 boot and
preserves its core records. An interrupted upgrade resumes when you start 1.6.0 again. A Store
refuses a live 1.5.5 writer and data newer than the running binary. Restoring the pre-upgrade
backup returns the deployment to 1.5.5 (see [rolling back](#rolling-back)).

A retired launch variable is either carried into the configuration with the same behavior or
refused with an explanation; worker count and upstream protocol never change silently.

### Telemetry queries

The OTLP export implementation prefixes bare span and span-event attribute names with
`busbar.`: for example `pool` becomes `busbar.pool`, `request_id` becomes `busbar.request_id`,
and `target` becomes `busbar.target`. Keys already containing a dot, such as `service.name`
and `http.request.method`, remain unchanged. Update collector transforms, dashboards, alerts
and saved queries that select the old bare names. When both spellings occur in one record,
the bare field is preserved under `busbar.original.<hex>` (with `.original` suffixes as needed
for uniqueness), where `<hex>` encodes the original field name's UTF-8 bytes.

The old top-level `metrics:` configuration was already retired in 1.5.3; use an `export:`
instance. If it remains in your files, complete the older-version upgrade before this procedure.

#### `/metrics` moves to the admin listener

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

#### Renamed metric families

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

#### Log-line changes

Every 1.5.5 boot and shutdown line is still said, in the same order, with lines 1.6 adds between
them, except the following, which changed. Update log searches and alerts that match them:

| 1.5.5 line | 1.6.0 line |
|---|---|
| `busbar starting version="<v>"` | `busbar starting version="<v>" crypto_backend="<backend>" crypto_module="<module>" data_workers=<n>`: the same line, with the crypto backend and module in use and the number of data workers (`BUSBAR_WORKER_THREADS`, `advanced.worker_threads`, `TOKIO_WORKER_THREADS`, in 1.5.5's order, else one per usable core). |
| `pool exhaustion policy pool=<pool> on_exhausted=<policy>` | Not said. A pool's exhaustion policy is the setting written in its plane's section of `config.yaml`. |
| `shutdown signal received; draining in-flight requests` | `shutdown signal received`, followed by one `shutdown drain: phase=<phase> remaining={...}` line per drain phase (`requests`, `settle`, `records`, `money`, `seal`, `journal`, `retire`). |
| `budget shutdown flush completed flushed=<n>` and `metering shutdown flush completed flushed=<n>` | Not said. Spend and metering are flushed in the drain's `money` phase; its `shutdown drain: phase=money` line reports what remains (`money_tails=held|none`). |

### Retired TLS upgrade flag

`UPGRADE_VERIFY_OFF` is refused in 1.6.0 for every egress class, including operator
infrastructure. Plugins must use the Need API and its core-held
`insecure_transport` policy; a plugin flag cannot disable certificate verification.

#### Declared upstream registrations

The core `upstreams:` and `advanced.allow_destinations` keys are removed (a configuration that still carries `advanced.allow_destinations` loads: the key is ignored and one warning line says so). Keep each upstream's `url` or `command`, `tls`, `auth`, `upstream_credentials`, and optional boolean `allow_private` within the registration declared by its plane. Private reach applies to that registration only; it does not bypass metadata, own-listener, or TLS checks. A top-level `upstreams:` key is refused as an unknown field, with guidance to move each entry into the registration that uses it; it is never assigned to a plane by guesswork.

A legacy A2A `client_identity: {cert: ..., key: ...}` is refused without modifying the source config. Combine the certificate chain and private key into one PEM secret and use `tls: {client_identity: {module: file, settings: {path: /run/secrets/client.pem}}}` in the canonical registration. The plane cannot combine opaque references, and neither part is silently discarded.

Direct contract plugins must rebuild against the current 1.6 SDK. The retired host policy
callback has been removed; principal scope decisions use the plane `ENTITLE` intent. Admission
rejects artifacts carrying an earlier common host-table layout fingerprint.

#### `on_exhaust: downgrade` is refused

1.5.5 rerouted a request to `downgrade_to` when a pool-scoped budget ran dry. 1.6.0 does not, so a
limit that states `on_exhaust: downgrade` or `downgrade_to` refuses the start, naming the group.
Remove both keys: the budget then refuses the request once it is dry. A group created over the admin
API with such a limit refuses the start as well: remove the limit on 1.5.5 before you upgrade. See
[Configuration → `groups`](configuration.md#groups).

#### Removed limits and drain settings

`limits.migration_index_bytes`, `limits.migration_value_bytes`,
`limits.datagram_line_memory_bytes` and `advanced.governance` are not 1.6.0 settings: each is
refused as an unknown key. Released 1.5.5 configurations do not contain them. The shutdown drain
budget is fixed at 20 seconds. `advanced.shutdown.deregister_delay` is not refused: it moved to
`shutdown.deregister_delay` (see [configuration reading](#configuration-reading)).

### Providers

The `providers:` library keeps its 1.5.5 format. No provider name changes, so keys, ledger rows and usage keep
their `provider` value. What `busbar-migrate` writes from a 1.5.5 configuration:

| 1.5.5 | 1.6.0 | Written by |
|---|---|---|
| `providers.<p>`: `api_key`, `protocol`, `base_url`, `error_map`, `path`, `path_base`, `auth`, `token_url`, `scope`, `subject`, `health` | The same keys, in the same place, under the same names | Nothing is written |
| Every provider name, shipped or your own | Unchanged | Nothing |
| `providers.<p>.allow_metadata_hosts` | Removed, with one report line (BUSBAR-3411) | The upgrade |
| A provider whose effective `base_url` is `http://` | The plane's `insecure_transport` acceptance, one audit row and one warning. A credentialed provider on a host that is not loopback is reported, not carried: see [transport security](#transport-security) | The upgrade |
| A provider whose `base_url` or `token_url` host (the one written in `config.yaml`, else the catalog's) is, or resolves to, a private or loopback address (RFC 1918, loopback, `localhost`, `::1`, CGNAT, unique-local; a name such as `ollama.internal` is resolved once, at the upgrade) | `providers.<p>.allow_private: true`, one report line, and one `migrate.private_reach_added` audit row (resource `provider:<p>:allow_private=true:base_url` or `:token_url`). 1.6.0 reaches a private address for a provider only under that key, whoever wrote its `base_url`. Nothing is written for a public, cloud-metadata or link-local host, or where the entry already states `allow_private`; metadata and link-local stay refused whatever is written | The upgrade |
| A plugin instance (identity provider, secret store, directory, store, exporter or hook) whose endpoint setting names a host that is, or resolves to, a private or loopback address | `private_reach: [<origin>]` on the instance: `https://host:port`, `http://host:port` on loopback, or `tcp://host:port` for a database, cache or directory URL; one report line and one `migrate.private_reach_added` audit row per origin. A plaintext `http://` endpoint on a private host that is not loopback cannot be listed: it is reported, not carried | The upgrade |
| Root `models:` and its `provider:` references | `pools.models`, references unchanged | The upgrade |
| The catalog 1.5.5 read (`BUSBAR_PROVIDERS`, `providers_file`, or beside `config.yaml`) | `providers_file:` names it. Your own file is kept; stray keys are removed and reported | The upgrade |
| A deployment on the shipped catalog | Reads the 1.6.0 shipped file. The other planes' entries are inert until your `providers:` names them | Nothing |
| MCP, A2A, decisions and streaming | Did not exist in 1.5.5: nothing is written | Nothing |

Private and loopback destinations: 1.5.5 dialled a configured private or loopback host (a local Ollama, an
on-premises identity provider, a database on 10.0.0.5) with no allowlist. 1.6.0's destination guard refuses one
on every outbound path unless the operator allowlists it: `allow_private: true` on a provider or plane
registration, or the origin in a plugin instance's `private_reach`. Writing a URL in `config.yaml` is not consent.
The two rows above carry 1.5.5's reach forward, so an upgraded deployment keeps dialling what it dialled. A call
to a host nobody allowlisted fails and logs BUSBAR-5051 naming the host and `allow_private`; boot is not refused
for a provider, while a store, secret store or identity provider that cannot reach its host fails its open. A
deployment that already ran a 1.6.0 pre-release does not rerun the upgrade: add the keys by hand.

What changed for a catalog file: it states endpoints only. `api_key`, `allow_private` and `insecure_transport`
are refused in it, naming the file, the entry and the key; write them under `providers.<name>` in `config.yaml`.
A reference to an entry never restates `protocol`: the entry owns it, and a reference from another plane's block
is refused. One host that speaks two dialects is two entries. The full key table and the examples are in
[The connection library](configuration.md#the-connection-library-providers).

### Other changes from 1.5.5

These changes reflect deliberate behavioral updates from 1.5.5. Each is a difference you can
see after the upgrade. Nothing here is carried back by an alias, a deprecated spelling or a
compatibility flag: 1.6.0 removes a 1.5.5 surface rather than keeping it beside the new one. The
[changelog](../CHANGELOG.md) lists the remaining behavior changes release by release.

#### Command line

Core owns the whole command line; no plugin of any kind defines a flag.

- `busbar --stdio` serves the one configured plane line route on the process's own stdin and
  stdout, for a host that runs Busbar as a child process. There is no `--mcp-stdio`. See
  [the MCP stdio entry point](https://github.com/GetBusbar/busbar-plane-tools/blob/main/docs/mcp.md#inbound-busbar---stdio).
- `--migrate-config`, `--migrate-overlay` and `--safe-mode` are gone, as described above.
  `--config-only` replaces `--safe-mode` and `--ignore-overlay`, which are usage errors naming it.

#### Listener TLS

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
naming the address bound at boot: restart busbar to change it. So is one that changes `public_url`
or the audiences of the routes while the issuer serves (`409 restart_required`). A written `issuer:` block that
cannot be built (a `signing_key` that does not resolve or is not a P-256 key, an `issuer` other than
`public_url`, or nothing to sign with) refuses boot and the apply, naming the key.

#### Authentication, keys and sign-in

- **The admin token becomes a digest during `busbar-migrate`.** `busbar-migrate` replaces the
  1.5.5 admin token (an `identity-providers.<name>.token:` secret reference) with a one-way
  SHA-256 digest in `config.yaml`, written in the reference's place as
  `settings: {sha256: "<64 lower-case hex>"}`; see [operator credential](#operator-credential).
  Core resolves the reference once during the migration; a `token:` on that definition is refused
  in 1.6.0. There is no opt-out and the boot warns. The digest is never logged; the audit label is
  `sha256[<index>]` plus the generation. Keep the plaintext token wherever your clients read it from: Busbar no longer holds it.
- **A reload changes the admin credential; an apply does not.** In 1.5.5 a reload or apply that
  changed the admin token (its `token:` reference, or the secret behind it) took effect at once. In
  1.6.0 a reload of `config.yaml` that changes or adds the operator credential still takes effect at
  once, and writes one `auth.operator.accepted` audit row per changed definition naming it and the
  change (never the credential). A reload that removes it is refused and the running credential
  keeps serving; restart to remove it. An apply or `document_patch` cannot change it: the operator
  credential is held to `config.yaml` and such a body is refused
  ([operator credential](operations.md#governance-and-the-admin-api)). `POST /api/v1/admin/keys/{id}/rotate` rotates the bearer credential of a minted virtual key.
- **`keys` is still core's.** Busbar mints virtual keys through `POST /api/v1/admin/keys` for an
  authorized administrator or through `POST /auth/token` for an eligible IdP identity.
- **Hosted sign-in runs through native auth plugins that declare login.** When preparing the
  1.6 configuration, carry any `client_id` or `client_secret` required by the provider into its
  `settings` (the upgrade does this). Keep `browser_login` for a provider whose plugin declares
  login (GitHub and OIDC redirect, LDAP credential form): it serves hosted sign-in at
  `/auth/token`. Hosted sign-in needs top-level `public_url` set to an `https` URL (`http` only
  for a loopback host); boot and reload are refused otherwise, and for a provider whose plugin
  declares no login while it has `browser_login`. For inbound identity and self-serve exchange,
  use a plugin that verifies IdP bearer tokens and include its provider name in `auth.chain`.
  [Token exchange](token-exchange.md)
- **LDAP subjects change form, and LDAP users get a new key.** The LDAP plugin's subject is now
  `ldap-v2:<b64url(host/base_dn)>:<attr>:<id>`, where `<attr>` is the directory attribute that
  holds the stable id and `<id>` its value. `subject_attribute` defaults to `auto`: the first
  present of `entryUUID`, `objectGUID` and `nsUniqueId`, read in the same directory operation that
  already resolves the user, so a 1.5.5 Active Directory configuration signs in with no new
  setting. An attribute you set explicitly is never skipped. There is no legacy alias for
  `ldap:<dn>`: a 1.6 sign-in does not match a 1.5.5 subject. 1.5.5 self-serve keys stay valid
  until revoked. Each user is issued a new key at their first 1.6 sign-in. To keep one principal
  across the change, use the cold [principal transition](operations/principal-transition.md) with
  a DN to `entryUUID` or `objectGUID` export taken before the upgrade. Install the 1.6.x
  `busbar-auth-ldap` plugin release alongside 1.6.0; an older LDAP plugin build does not
  produce this subject form.
- **Operator plugins are first-party only.** `plugins.trust.operator` is reserved; a
  configuration that sets it is refused with a named error.
- **A node with a measured clock skew above 5 seconds refuses virtual-key and stateless-ticket
  admission.** The store's clock is the only expiry authority. 1.5.5 served these requests on
  any skew. A stale measurement does not refuse. Keep node clocks synchronized.
- **An identified principal that earns no grant is refused with `403` `insufficient_scope`.** 1.5.5 admitted it
  ungoverned and booked its spend to `anonymous`. The migrator's wildcard role bindings,
  described under [grants and hooks](#grants-and-hooks), keep existing access; narrow them.
- **A key whose stored `expires_at` has passed is refused with `401`**, and the refusal is
  audited. 1.5.5 enforced only the signed token's own expiry.
- **A disabled key stays disabled and a revoked key is permanent.** Token exchange answers
  `403` with `BUSBAR-4043` for an administratively disabled or revoked key. An admin `PATCH`
  to re-enable a revoked key answers `409` with `BUSBAR-4044`. Deleting the key lets the user
  mint a new one on the next exchange.
- **The hosted sign-in page at `/auth/token` is no longer byte-identical to 1.5.5.** Its copy button's fallback now removes the temporary element that held your key on every path, including when the browser refuses the copy; status, headers and the sign-in form are unchanged, and the page length grows by 96 bytes.
- **A carried self-serve key is bound to the provider that minted it, when the upgrade can tell.**
  A 1.6.0 self-serve key names the identity provider it was issued through; a 1.5.5 key named
  none. When the 1.5.5 configuration names exactly one identity provider able to mint self keys
  (one in `auth.chain` other than `keys`, or one with a `browser_login` block), the upgrade
  writes that provider's name on every carried self-serve key. When it names more than one, the
  carried keys name no provider, and the first token exchange for a key's subject adopts the key
  for the provider that verified the caller: the admin audit log records `self_serve.adopt` /
  `applied` on `subject:<subject>#provider:<provider>`, and the node logs `BUSBAR-4072` at WARN
  naming the subject and the provider, never the key. Every other provider is then refused for
  that subject (`BUSBAR-4043`). If a provider adopted a key that was not its user's, delete the
  key; the subject's next sign-in issues a new one.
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
  route needs; see the [1.6.0 SDK](#plugin-authors-rebuild-against-the-160-sdk).
- **New: delegated credentials (`POST /auth/delegate`, `DELETE /auth/delegate/{id}`).** Off until
  `auth.policy.delegated_mint.enabled` is set; nothing changes for a 1.5.5 configuration. The
  path `/auth/delegate` and every path under it are core's: no plane or plugin route answers there. See
  [delegated credentials](delegated-credentials.md).
- `POST /api/v1/admin/ledger/amend-rate-history` needs only a `full` admin grant;
  `auth.operator_pub` is gone, so stop signing corrections.

#### Configuration reading

- **YAML is read as YAML 1.2.** A NEL character (U+0085) is content, not a line break, and an
  alias bomb is refused even inside a field that is otherwise ignored. 1.5.5 differed on both.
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
- Operator settings left `advanced` for their own sections: `advanced.response_headers` is
  `telemetry.response_headers`; `advanced.tls`, `advanced.proxy_resolution` and `advanced.block_private_addresses` are under `outbound`; and
  `advanced.shutdown.deregister_delay` is `shutdown.deregister_delay`, whose default is now none (v1.5.5 had no
  interval). A configuration carrying one loads and behaves the same: the value is carried to the new home (a new key
  also written wins), one warning line names the move, and the old key is never written back.
- `advanced.upstream_http1_only`, `advanced.upstream_h2_prior_knowledge`,
  `advanced.trusted_proxies` and `advanced.forwarded_header` are not settings of this release: an old configuration
  carrying one loads, ignores it and says so in one warning line.

#### Plane names in integrations

Use **models, tools, agents, streams and decisions** for the five planes. Match plugin diagnostics on the implementation identity as well as the number. For example, the tools catalog contains `BUSBAR-busbar-plane-tools-7108`. Model, tool and agent diagnostic catalogs use the corresponding `busbar-plane-models`, `busbar-plane-tools` and `busbar-plane-agents` prefixes. The streams diagnostic catalog in this build still contains `BUSBAR-busbar-plane-streaming-7110`. Keep that spelling in alert rules for this build.

| Former plugin identity | Current identity |
| --- | --- |
| `busbar-plane-llm` | `busbar-plane-models` |
| `busbar-plane-mcp` | `busbar-plane-tools` |
| `busbar-plane-a2a` | `busbar-plane-agents` |
| `busbar-plane-streaming` | `busbar-plane-streams` |

A client that starts Busbar with `--stdio` supplies `BUSBAR_<INSTANCE>_STDIO_CREDENTIAL`. Use the served instance name in uppercase, replacing punctuation with underscores. For the `busbar-plane-tools` instance this is `BUSBAR_BUSBAR_PLANE_TOOLS_STDIO_CREDENTIAL`. Keep the protocol words (`mcp`, `a2a`) in connection entries and use the existing wire paths. The models plane still declares `pools:` and grants pools through `allowed_pools`.

#### Plugins and diagnostics

- **1.5.5 plugins are refused.** Each plugin ABI version is its 1.5.5 value plus one and must
  match exactly. A 1.5.5 build, including the published 1.5.5 stores, is refused cleanly: the plugin is not loaded and the
  refusal prints an explanation of what did not match and how to rebuild; it carries no download link.
  The refusal is printed, not written to the audit log. Rebuild or install the 1.6.0 release.
  Third-party authors follow the [SDK migration note](#plugin-authors-rebuild-against-the-160-sdk).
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
- **A plugin's private endpoint URL states its port.** A plugin instance that reaches operator
  infrastructure or loopback (a store, a directory, a secret store) is admitted only when the URL
  you wrote at one of its module's endpoint settings names that host and port. Only an `http`,
  `https`, `ws` or `wss` URL may leave its port to the scheme's default; any other URL with no
  port (`redis://cache.internal/0`, `ldaps://dir.internal/`) is refused at load with "state the
  port" ([BUSBAR-3164](errors/1.6/BUSBAR-3164.md)). The upgrade keeps a 1.5.5 configuration
  booting: at each endpoint setting an installed plugin declares, it writes the port the module
  dialled into such a URL, right after the host (`redis://cache.internal:6379/0`), keeping the
  userinfo, an IPv6 address's brackets and the rest of the URL as written, with one report line
  naming the setting, the scheme and the port, never the URL. A URL listing more than one host gets
  the port after each listed host that states none; a list the upgrade cannot read is left as
  written and named. The port is the one the plugin's distribution entry states for the scheme
  (the store plugins for `postgres`/`postgresql` 5432, `mysql`/`mariadb` 3306 and
  `redis`/`rediss`/`valkey`/`valkeys` 6379, the directory plugin for `ldap` 389 and `ldaps` 636);
  a URL of a scheme no entry states (`mongodb://`, `amqp://`, `nats://`) is left as written, and
  its report line names the setting and the scheme: state its port yourself before 1.6.0 starts.
  A URL written with `${VAR}` is not rewritten; its report line names the setting, and you state
  the port yourself.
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

#### Hook signal, export stream and export field names

1.6.0 names kinds, never a plugin: every hook signal, export stream and export field whose 1.5.5 name carried a plugin word (model, pool, tool, prompt, completion, decision, token, message, finish reason) has a kind-generic name. Stream numbers and field bits do not move; hook signal bits after the removed `request_tool_count` move down by one. A hook's `signals:` list and an export's `streams:` and `fields:` lists take the 1.6.0 names; a 1.5.5 name there is refused. Every 1.5.5 name has exactly one row below (`abi-1.5.5-to-1.6.0.tsv`, checked against the code by `abi_1_5_5_wire_mapping`).

- `request_tool_count` is removed from core, with the hook request flag `REQUEST_HAS_TOOLS` and the projection fact `PJ_TOOL_COUNT` (0x13): a count of declared definitions has no meaning common to every kind. A plane that has one states it as its own projection field, which a hook receives by that name.
- `request_message_count` and `request_system_chars` are retired, with the projection facts `PJ_MESSAGE_COUNT` (0x12) and `PJ_SYSTEM_CHARS` (0x14): a chat turn count and a system prompt's chars are no kind vocabulary. A config that names either signal still loads; the signal is dropped with a warning. The models plane states `message_count` and `system_chars` as its own projection fields, so a hook (and a webrequest sidecar) still receives them by those names on that plane; the other planes state neither. A plane image that still states 0x12 or 0x14 has the fact dropped by core. After a hook rewrite, core drops every field a plane stated by its own name; a plane that wants one shown to later hooks states it again in its rewrite answer.
- A hook's `rewrite` reply is the receiving plane's own document: core reads no word of it (the 1.5.5 reply reader is removed from core) and hands it to the plane only when it is one JSON object whose every top-level key the plane states as a `D_REWRITE_KEY`. Any other reply is refused whole before the plane (BUSBAR-6021, `busbar_hook_rewrite_refused_total`) and the hook's failure policy applies, so a hook that names a key the plane no longer applies is never silently bypassed. The models plane takes `messages` and `tools` (the 1.5.5 keys, unchanged); a plane that states no key takes no rewrite. Hook images produce these keys, not the config, so the migrator moves nothing.
- `prompts` (7) and `completions` (8) are removed: they were one plane's content shape, never produced (1.5.5 refused a subscription to either too). Their numbers are retired in the export kind (`RETIRED_STREAMS`) and never reused; `content` (9) is the one content stream. The upgrade drops them from a `streams:` list and says so; a 1.6.0 config naming them is refused.
- `decisions` is the routing-provenance stream: `routing`.
- The export fields `provider`, `tokens_in`, `tokens_out`, `messages`, `content` and `finish_reason` are removed from core: each was one plane's record shape, not a kind word. A plane states such a value as its own declared fact, which a `logs` sink receives as `attr.<name>` (its label facts), `attributes` (its sealed record attributes) or `usage` (its sealed class counts); the `costs` stream carries `usage` and `cost_cents`. Their bits stay unused. The upgrade drops them from a `fields:` list and says so; 1.5.5 never produced any of them, so no `fields:` list 1.5.5 accepted named one.

| Vocabulary | 1.5.5 name | 1.6.0 name | 1.6.0 number | Note |
|---|---|---|---|---|
| export-stream | `metrics` | `metrics` | 0 | unchanged |
| export-stream | `logs` | `logs` | 1 | unchanged |
| export-stream | `traces` | `traces` | 2 | unchanged |
| export-stream | `costs` | `costs` | 3 | unchanged |
| export-stream | `decisions` | `routing` | 4 | renamed |
| export-stream | `events` | `events` | 5 | unchanged |
| export-stream | `identity` | `identity` | 6 | unchanged |
| export-stream | `prompts` | removed | - | removed from core: one plane's content shape, never produced; content export is the `content` stream (9); the number stays retired, never reused |
| export-stream | `completions` | removed | - | removed from core: one plane's content shape, never produced; content export is the `content` stream (9); the number stays retired, never reused |
| export-field | `correlation_id` | `correlation_id` | 0 | unchanged |
| export-field | `ts` | `ts` | 1 | unchanged |
| export-field | `ingress_protocol` | `ingress_protocol` | 2 | unchanged |
| export-field | `pool` | `member_set` | 3 | renamed |
| export-field | `model_requested` | `member_requested` | 4 | renamed |
| export-field | `model_served` | `member_served` | 5 | renamed |
| export-field | `provider` | removed | - | removed from core: one plane's record shape, not a kind word; the plane states it as its own declared fact, which a logs sink receives as `attr.<name>`, `attributes` or `usage`; the bit stays unused |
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
| export-field | `tokens_in` | removed | - | removed from core: one plane's record shape, not a kind word; the plane states it as its own declared fact, which a logs sink receives as `attr.<name>`, `attributes` or `usage`; the bit stays unused (`costs` carries `usage`) |
| export-field | `tokens_out` | removed | - | removed from core: one plane's record shape, not a kind word; the plane states it as its own declared fact, which a logs sink receives as `attr.<name>`, `attributes` or `usage`; the bit stays unused (`costs` carries `usage`) |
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
| export-field | `messages` | removed | - | removed from core: one plane's record shape, not a kind word; the plane states it as its own declared fact, which a logs sink receives as `attr.<name>`, `attributes` or `usage`; the bit stays unused (content export is the `content` stream) |
| export-field | `content` | removed | - | removed from core: one plane's record shape, not a kind word; the plane states it as its own declared fact, which a logs sink receives as `attr.<name>`, `attributes` or `usage`; the bit stays unused (content export is the `content` stream) |
| export-field | `finish_reason` | removed | - | removed from core: one plane's record shape, not a kind word; the plane states it as its own declared fact, which a logs sink receives as `attr.<name>`, `attributes` or `usage`; the bit stays unused |
| hook-signal | `requested_model` | `requested_member` | 0 | renamed |
| hook-signal | `request_total_chars` | `request_total_chars` | 1 | unchanged |
| hook-signal | `request_message_count` | `request_message_count` | 2 | unchanged; retired: accepted and dropped at load with a warning (a chat turn count and system chars are no kind vocabulary; a plane that has them states them as its own projection fields) |
| hook-signal | `request_tool_count` | removed | - | removed from core: no generic meaning; a plane that has a count of declared definitions states it as its own projection field |
| hook-signal | `request_system_chars` | `request_system_chars` | 3 | unchanged; retired: accepted and dropped at load with a warning (a chat turn count and system chars are no kind vocabulary; a plane that has them states them as its own projection fields) |
| hook-signal | `candidate_breaker_state` | `candidate_breaker_state` | 4 | unchanged |
| hook-signal | `candidate_error_rate` | `candidate_error_rate` | 5 | unchanged |
| hook-signal | `candidate_latency_p95_ms` | `candidate_latency_p95_ms` | 6 | unchanged |
| hook-signal | `routing_policy` | `routing_policy` | 7 | unchanged |
| hook-signal | `response_tokens_out` | `response_units_out` | 8 | renamed |
| hook-reply | `messages` | removed | - | removed from core: the hook rewrite reply is not read by core in 1.6.0; the body is the plane's own conversation document, handed through opaque and refused by the plane when it does not fit |
| hook-reply | `tools` | removed | - | removed from core: the hook rewrite reply is not read by core in 1.6.0; the body is the plane's own conversation document, handed through opaque and refused by the plane when it does not fit |
| hook-budget | `bucket_id` | `bucket_id` | 0 | unchanged |
| hook-budget | `budget_group` | `budget_group` | 1 | unchanged |
| hook-budget | `pool` | `member_set` | 2 | renamed: the budget bucket's member-set scope in the hook routing context (`context.budget[]`); absent on a group-wide bucket, as in 1.5.5 |
| hook-budget | `spend_micros_at_current_rate` | `spend_micros_at_current_rate` | 3 | unchanged |
| hook-budget | `remaining_micros` | `remaining_micros` | 4 | unchanged |
| hook-budget | `window_start` | `window_start` | 5 | unchanged |
| hook-budget | `budget_period` | `budget_period` | 6 | unchanged |

#### Requests and callers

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

#### Support policy

Each `x.y` line receives security fixes until the later of 12 months after `x.y.0` or 6 months
after the next `x.y.0`. 1.5.5 is the only supported source for this upgrade.

### 1.5.5 deployments that used a configuration overlay

Run the standalone `busbar-migrate` binary against your 1.5.5 `config.yaml` to fold the old
overlay and stamp `config_version: 1` in place. Follow the stop, backup and artifact
prerequisites in the [upgrade guide](#upgrade), including the additional full-stop requirements
for [shared core record-format changes](#shared-datasets-with-a-changing-core-record-format).

```sh
export BUSBAR_MIGRATION_RECOVERY_KEY_FILE=/run/secrets/busbar-migration-key
busbar-migrate /deployment/config.yaml
busbar --config /deployment/config.yaml --validate
busbar --config /deployment/config.yaml
```

Keep the old secret sources and working directory available. Mount the configuration directory
writable for `busbar-migrate`'s file replacements and sibling backups; a single-file mount does
not support those replacements. Keep `BUSBAR_PROVIDERS`, if used by 1.5.5, during
`busbar-migrate` so migration captures the same catalog. Calling `busbar --validate` or starting
`busbar` on an unstamped 1.5.x config refuses with `BUSBAR-9007` and directs you to run
`busbar-migrate` first without writing anything.

#### Selection and folding

The upgrader selects `config.overlay.file`, otherwise a nonempty `BUSBAR_CONFIG_OVERLAY` when
the selector is absent or null, otherwise `busbar-overlay.json` beside the config. Relative
`config.overlay.file` paths resolve beside the config; an environment-selected relative path uses the working
directory. A locked configuration has no overlay. A file 1.5.5 could not write was not read
by that version and is not folded. Review the report naming the selected absolute path and
whether it was folded, absent or not writable; investigate an unexpected absence.

For a mutable config, `config.overlay: false`, `true` or `{file: null}` refuses with guidance
rather than selecting the default file; 1.5.5 refused those forms too. A locked config skips
overlay selection. Values containing a literal `${` refuse folding because moving them into
interpolated YAML would change their meaning; preserve the original and resolve the named value
deliberately. Migration does not guess a replacement value.

Recognized settings, definitions and removals are folded with their old semantics. Conflicting
definitions, invalid recognized shapes and unsupported default-hook ordering refuse instead
of guessing. Unknown top-level keys in an otherwise valid overlay are dropped and reported
by name, as 1.5.5 ignored them. This rule does not permit unknown current configuration or
plugin settings. Old plugin rollback pins are also dropped and reported: their 1.5.x artifacts
cannot load on the new ABI.

Invalid JSON, duplicate JSON keys, unsupported versions, an oversized file (over 64 MiB) or
an unreadable selected file refuses migration. Resolve the refusal or deliberately preserve
and move aside the unwanted file before retrying. Do not use `--config-only` to bypass
settings that still need folding; it refuses an upgrade with such an overlay.

#### Handoff and recovery

`busbar-migrate` checks existing config and overlay backup conflicts under its directory lock
before writing. Preserve the Store snapshot and every recovery file until the upgrade is verified.

After `busbar-migrate` completes write-back, the accepted configuration carries `config_version: 1`
and the encrypted rollback envelope at `<config>.1.5.5` retains the original configuration for
explicit restore (`busbar-migrate --restore <config.yaml>`). Once stamped, `busbar` reads the
configuration as written; a newer unsupported stamp refuses startup. Do not add a stamp by hand
to bypass `busbar-migrate`: it does not establish that the configuration or Store has the current
format.

The upgrade seals the original overlay bytes at `<overlay>.1.5.5`. Its old path is guarded by a directory
containing `busbar-1.6-folded`. Keep that guard while an old executable could still launch.
An interrupted fold can leave `<overlay>.busbar-folding`. If both an ordinary overlay file and
a folding copy exist, stop all writers and reconcile the snapshots; do not delete one to
force progress. Preserve recovery files until the deployment and any rollback are verified.

A stamped boot reads current YAML and the Store overlay, never the old file or its selector.
`--safe-mode` and `--ignore-overlay` are removed (usage errors naming `--config-only`). After migration, `--config-only` reads the base configuration
alone and leaves the Store overlay intact; omit it to apply the stored configuration again.

Preserve the existing signing-key reference and material, revocations, expiry, limits and
accounting in the original Store. Released 1.5.5 had one effective rate card rather than dated
card history; retain that card, including its overlay values, as the opening current card.
Identity transitions needing trusted historical IDs remain explicit cold maintenance; a
mutable username cannot establish a stable numeric identity.

Verify `GET /readyz`, administrative access, supported traffic and Store recovery before
accepting the upgrade. For rollback, stop the new cohort and restore the complete Store and
configuration snapshot together, including the old overlay path. Restoring only the YAML
backup does not undo Store changes. See [rolling back](#rolling-back).

### Plugin authors: rebuild against the 1.6.0 SDK

A 1.5.5 plugin does not load in 1.6.0: rebuild it against the 1.6.0 SDK, `busbar-plugin-sdk`. Linked
and dropped-in plugins use the same interface. An image whose versions do not agree with the engine
is refused at admission, before its library is loaded or the plugin opens.

Operators run `busbar-migrate` for the 1.5.5 -> 1.6.0 config upgrade as usual. Rebuilding a
plugin is an author task; it does not introduce any additional per-plugin migration tool.

#### Contract versions

Each contract has a version `first.second`: the core contract and each of the seven kind contracts
has its own (`busbar_plugin_sdk::versions`). The first number moves when something existing is
changed or removed; the second when something is added. In 1.6.0:

| Contract | Kind code | First number |
|---|---|---|
| core | | 2 |
| store | 1 | 3 |
| secret | 2 | 2 |
| auth | 3 | 3 |
| hook | 4 | 2 |
| export | 5 | 3 |
| plane | 6 | 1 |
| transport | 7 | 1 |

The loader reads the image's stamp and admits it only when, for core and then its kind, the first
number equals the engine's, the second is not above the engine's, and the fingerprint is exactly
that version's (`crates/plugin-loader/src/admit.rs`). Use the SDK constants rather than copying
numbers. The new 1.6.0 interface items are listed in
[plugin interface 1.6 growth](plugin-interface-1.6-growth.md).

Auth: the `Auth` trait gained the optional `frame` method (`M_FRAME`, slot 5). Its SDK default answers
unsupported, so an auth image without a `STYLE_FRAME` style needs no code change; it only re-packs against
the new auth fingerprint. A `STYLE_FRAME` style also states `STYLE_PER_REQUEST`, answers `CHAIN_SEED` from
`outbound`, and implements `frame` (FR_OUT and FR_CHAIN_NEXT).
Auth revision 2 and plane revision 4 (H-MCP-AUTHZ) are ADDED items: an image built earlier keeps loading unchanged.
A caller-connection style that wants to connect after the member's challenge states `STYLE_CALLER | STYLE_CHALLENGE`
and reads `L_CHALLENGE` and `L_PRIOR_GRANT` on BEGIN; a plane states the member's `Bearer` challenge as
`F_MEMBER_REFUSAL` beside `FC_AUTH` (see [plugins](plugins.md)).
Plane revision 4 also adds the fact `F_ASK_PENDING`: a plane that relays an ask on an
output-gated route states it so the held output is screened and handed on at once; an image built earlier keeps
loading unchanged and its output windows are held as before.
The trait also keeps `verify_io` (`M_VERIFY_IO`, slot 6): the verify an image declares instead of `verify`
when its check needs I/O. It receives the request as records (Q_METHOD, Q_PATH, Q_QUERY, Q_AUTHORITY, one
PAIR per header, Q_PEER, Q_TLS_CERT, Q_BODY, Q_ISSUED after an ISSUED_WANTED lookup, then FACT(F_NOW_S)) and
answers as `verify` does.

#### One header, one symbol

A plugin's only busbar dependency is `busbar-plugin-sdk`; its one busbar dev-dependency is the test
host, `busbar-plugin-test`. It cannot depend on another plugin, the loader, the kernel or a core
adapter.

The complete glue for a plugin is:

- the kind trait (`busbar_plugin_sdk::{Store, Secret, Auth, Hook, Export, Plane, Transport}`) and
  `busbar_plugin_sdk::plugin::Open`, implemented by the plugin's type;
- `busbar_plugin_sdk::plugin!(<Kind>, <Type>)` in the logic crate, which emits the stamp, the kind
  table and `pub static PLUGIN`. Optional arms, in this order: `engine_min`, `engine_max`,
  `out_of_process`, `former_names`, `name`;
- `busbar_plugin_sdk::export!(<logic crate>::PLUGIN)` in the dropped-in `cdylib` crate only, which
  emits the one exported symbol, `busbar_plugin`.

A linked build registers `&<logic crate>::PLUGIN` with the loader and exports no symbol. The usual
layout is a logic rlib that forbids `unsafe` and exports nothing, beside a thin `cdylib` crate whose
only line of glue is `export!`; it also forbids `unsafe`, because the macro carries the one
`#[unsafe(no_mangle)]` token.

Build with `panic = "unwind"` (the default). The SDK's entry shims catch a panic and report it as a
fault rather than unwinding across the boundary.

#### Kind-bound access

The host issues caller identity. Plugins cannot construct its namespace or incarnation authority or
mint a kernel seal. Host calls check the bound kind, lifecycle phase and instance before they run;
C and raw ABI callers meet the same checks. Revoked or stale handles do not regain authority on
reopen.

#### Preserve custody and domain ownership

Secret-bearing buffers use the SDK's wiping storage (`busbar_plugin_sdk::secure`). Return opaque held
values and release readable material as soon as the operation permits. Do not duplicate readable
token storage or turn secrets into ordinary request headers when the host's credential mechanism
applies.

A store implements native persistence primitives, not accounting, credential revocation or plane
rules. Core prepares operations and owns replay, arithmetic and domain relationships. Plugins do
not know which other plugin consumes their output. Automatic migration coordination belongs to
core's migration path; a store supplies its native inspection and bootstrap adapter.

#### Hook signal, export stream and export field names (plugin authors)

A hook plugin that requests signals, and an export plugin that names streams or reads record fields, rebuild against these 1.6.0 names. Core names kinds, never a plugin, so the names that carried a plugin word changed; each 1.5.5 name has exactly one row (the same table, `abi-1.5.5-to-1.6.0.tsv`, is checked against the code by `abi_1_5_5_wire_mapping`). Export stream ids (`STREAM_*`) and the bits of the kept fields do not move (a removed field's bit stays unused, and an exporter that read `provider`, `units_in`, `units_out`, `request_items`, `content` or `end_reason` from a record reads the plane's declared `attr.<name>` or the sealed `usage` instead): `STREAM_DECISIONS` is `STREAM_ROUTING` (4), `STREAM_PROMPTS` (7) and `STREAM_COMPLETIONS` (8) are removed, their ids retired (`RETIRED_STREAMS`): an image that names 7 or 8 in D_STREAMS is DescribeInvalid. Hook signal bits after the removed `request_tool_count` move down by one, and the hook view no longer carries `REQUEST_HAS_TOOLS` or the `PJ_TOOL_COUNT` fact; a plane that has such a count states it as its own projection field. A hook that answers with a `rewrite` reply names its injected definitions array `definitions`, not `tools`: the reply may carry only `messages` and `definitions`, and a 1.5.5 image that still writes `tools` (even `"tools": []`) has its whole rewrite refused, so the hook's failure policy applies. Rebuild such a hook before upgrading.

The full 1.5.5 to 1.6.0 name table is [Hook signal, export stream and export field names](#hook-signal-export-stream-and-export-field-names) above: every 1.5.5 name has exactly one row there.

#### The interface move: what a plugin edits, per row

The 1.6.0 interface changed once, in one prepared move, and is then frozen. Each line names what a plugin
built against an earlier 1.6.0 development SDK changes; the identifiers and values are in
[plugin interface 1.6 growth](plugin-interface-1.6-growth.md), "The interface move: one line per row".

- Row 2: delete every use of `plane::tag::OBS_*`, `ObsScopeRec`, `ObsScopeAns`, `ObserveRec`, `ObsReceipt` and
  the `OBS_*` constants (and `FakeNeeds::observe` in tests). A plane that bills a background run states its final
  usage once with `RUN_USAGE` (nested `WK_REF`, then `RU_EVIDENCE`), and every `WORK_OPEN` states `WK_LIFETIME`.
- Row 3: `section::POOL_MEMBER_NAME_KEY` and `section::POOL_MEMBER_MODEL_KEY` are gone; a plane that read those keys
  names its own.
- Row 4: `F_TOOL` is `F_NAMED_UNIT`.
- Row 5: import `RefusalCode` from `busbar_contract::caps`, not `busbar_contract::plane::codes`.
- Row 6: `BudgetBucketState.pool` is `member_set`.
- Row 7: a conformance `shapes.tsv` names its first column `protocol`, and the kit's `ShapeRow.dialect` is
  `ShapeRow.protocol`.
- Row 8: delete `SIGN`, `SIGNED`, `SG_*`, `SignRec`, `SignedRec` and `SIGN_JWS_*` (tests too: `tag::SIGN`,
  `PlaneOut::Sign`); a plane stating them is refused.
- Row 9: a plane that pushes on a caller's behalf states `plane::held_push(d)` and sets the target once with
  `PUSH_TARGET` (`PushTargetRec`, `PT_DELETE` to remove it); a later push names the reference core answered, never
  a URL or a header. A DATA unit's push that carries its own address is refused (BUSBAR-7120).
- Row 10 (superseded by SDK rc.2): the usage-class flags left with the plane's money records. A plane states its
  ledger things with the generic `D_LEDGER` item, and every thing may stay unpriced: it is recorded, billed nothing
  and never refuses a configuration.
- Row 11: usage a plane cannot read is one `USAGE_UNREAD` record (`UR_UNREADABLE` or `UR_TRUNCATED`).
- Row 12: a store states `FB_ATOMIC_COMMIT` in its one `facts` call (`facts(.. | store::FB_ATOMIC_COMMIT)`) and its
  conformance subject implements `Subject::interrupt_next_commit`, so the kit's crash case
  (`interrupted_commit_is_all_or_nothing`) runs natively. A store without the bit is refused at open (BUSBAR-3180).
- Row 14: a C plugin initialises the `bb_call` `pairs` word and reads pair lists only through `bb_call_pairs`.
- Row 15: a plane whose protocol can carry the caller's credential states it with
  `plane::protocol_caller_carrier(d, word, field, scheme)`; the scheme is `Bearer`, on the `authorization` field only.
- Row 16: no code change; a running `USAGE` report is cumulative and never lower than the last one.
- Row 17: every config position whose operator-written value names a host core dials is declared with
  `Describe::endpoint_path(records::endpoint_purpose::FETCH, "/pointer")`; a browser-login target with
  `BROWSER_REDIRECT`. Never declare a position core writes (a plane's `public_url_path`: admission refuses an
  endpoint path at, above or under it) and never a position that is only compared.
- Row 18: a transport's `ingest` and `timer` answers start with one `transport::tag::TAKEN` record: the bytes it
  actually framed (0 on a timer). Bytes it will never frame are not taken: core closes on the residue.
- Row 19: delete any `LendCredential` impl.
- Row 20: `SRC_ESTIMATED` and `SRC_FLOOR` are gone: usage is `SRC_REPORTED` or `USAGE_UNREAD`, never a guess stated
  as reported usage; `EXPECT`'s `source` is 0.
- Row 21: an export plugin that is an audit destination states `D_AUDIT` and answers `deliver(STREAM_AUDIT)`. In
  1.6.0 no plugin is an audit destination (the audit feature is not in 1.6.0); `busbar-export-file` takes only the pin.
- Row 22: `h.digest(..)?` becomes `let mut d = Digest::empty(); h.digest_into(.., &mut d)?` (the same for `hmac`,
  `hmac_parts`, `pbkdf2_sha256`); `d.clone()` becomes `d.copy_into(&mut e)`. No plugin function returns a `Digest`
  or 32-byte key material by value.
- Row 24: Rust plugins change nothing (the stamp takes `<kind>::REVISION`); a C plugin sets
  `.kind_revision = BB_SECRET_REVISION` (a stamp stating 0 is refused).
- Row 25: a plane states `W_MEMBER` right after `rendezvous(RV_ACCEPT)` in the same answer, and the later FORWARD
  restates the same walk (every want equal), or it is refused.
- PT2b F12: `W_CAPABILITY` (0x102), `W_AFFINITY` (0x105), `F_MEMBER` (0x200), `F_TASK_ID` (0x206),
  `F_UPSTREAM_REQUEST_ID` (0x208) and `F_UPSTREAM_STATUS` (0x209) are gone
  (`plane::RETIRED_VALUES`). The sticky key is `W_STICKY`; a capacity a member must carry is a `W_NEEDS`. A fact
  only your plane means (an agent task id) is a `D_FACT_KEY` you declare in 0x300..=0x3FF under your own name. A
  retired want beside an `RV_ACCEPT` is refused; after a FORWARD core reads it as nothing, and a retired fact is an opaque fact core reads as nothing.
- PT2b F13G: a plane whose `rewrite` applies a hook REWRITE states each top-level key it applies as `D_REWRITE_KEY`
  (0x01CF, at most 16; SDK `plane::rewrite_key`). A plane that states none is handed no REWRITE.
- PT2b F22R: `D_UPSTREAM_CARRIER` (0x01CC) is retired (`plane::RETIRED_VALUES`), never reused: nothing in core
  read it. Delete any `plane::upstream_carrier` call; an image that still states it is refused at load.

#### Build and test

Pin `busbar-plugin-sdk` and `busbar-plugin-test` to one immutable engine revision, and record it in
`.busbar-ref`. Keep manifests and lockfiles coherent with that revision. Do not use sibling checkout
overrides in committed plugin manifests.

`busbar-plugin-test` runs one suite per kind against the plugin's own static and against its built
`cdylib` through real admission. Build the cdylib first and supply its path in
`BUSBAR_PLUGIN_CDYLIB`; a missing library is a failure, not a skipped test.

These boundaries prevent accidental architectural coupling and enforce runtime authority at the
ABI. Native plugins remain trusted native code; this is not a sandbox for intentionally hostile
machine code.

## Older releases to 1.5.5

For anyone on 1.3, 1.4 or 1.5.0 to 1.5.4 (1.2.x configs convert too).

The upgrade path is: any older version → 1.5.5 → 1.6.0. 1.6.0 converts only 1.5.5 data and
config. Going through 1.5.5 means every upgrade runs on proven code.

**Everything on this page describes the 1.5.5 binary, not 1.6.0.** Several things below do not exist
in 1.6.0: `busbar --migrate-config` is gone; each retired launch environment variable is reported at boot (BUSBAR-3029), and
only `BUSBAR_PROVIDERS` and the two upstream HTTP flags are still read as 1.5.5 read them; `config:` accepts only `locked` (the `config.overlay` block is refused); and a
provider `api_key` that does not resolve refuses startup. The [1.6.0 guide](#155-to-160) is
authoritative for 1.6.0.

**Which page do I need?** On 1.5.5: [Upgrade from 1.5.5 to 1.6.0](#155-to-160). On anything
older: this page first, run 1.5.5 once so it converts your data, then the 1.6.0 page.

---

### Upgrade to 1.5.5

1. **Install 1.5.5.** Durable stores are signed plugins: install the 1.5.5 build of each one you use.
2. **Convert the config** with the 1.5.5 binary:

   ```sh
   busbar --migrate-config old.yaml > config.yaml
   ```

   It prints the new YAML on stdout and a TODO/WARNING summary on stderr, and takes a config from
   1.2.x onward all the way to the 1.5.5 shape. Review every line, especially each
   `allowed_pools: []`, whose meaning flipped from *all pools* to *none* in 1.5.0. An unconverted
   config refuses to start with a message naming what to write instead.
3. **Do the steps for the version you are leaving:**
   - **1.4.x or older:** every virtual key stops working; re-mint keys after starting
     ([static token auth](#1-static-token-auth-authclient_tokens--busbar_client_token--signed-minted-keys)).
     A durable store is dropped and recreated on first open, so usage history resets.
   - **1.5.0:** set `auth.signing_key` explicitly ([1.5.0 to 1.5.1](#from-150-151)).
   - **1.5.2 or older:** a CI job that runs `busbar --validate` needs the secret references it
     names ([`--validate` resolves secrets](#153-behavior-change-busbar---validate-resolves-secret-references)).
   - **Read-only config directory (1.5.2 or older):** choose an overlay path or `config.locked: true`
     ([read-only config](#upgrade-action-for-read-only-config-deployments)).
4. **Validate and start.** `busbar --validate`, then start 1.5.5 and let it run once, so it
   converts your store. If Busbar starts, the upgrade is complete; there are no silent fallbacks.

The sections below list every change by release.

---

### From 1.2.x: routing, hooks and auth (1.3)

1.3 moved routing and hooks into one per-pool `hooks:` list and replaced `auth.mode`.
`busbar --migrate-config` in 1.5.5 rewrites all of these; the 1.5.5 shape is shown.

| 1.2.x | 1.5.5 |
|---|---|
| pool `route: <weighted\|cheapest\|fastest\|least_busy\|usage>` | pool `hooks: [<same>]` (`weighted` is the default; just delete `route: weighted`) |
| `route: socket\|webhook` with a `policy:` block | a `kind: hook` plugin in the top-level `hooks:` map, named in the pool's `hooks:` list ([hooks](#2-hooks-the-top-level-hooks-registry--built-in-socketwebhook-transports--kind-hook-plugins)) |
| `policy.send_prompt: true` | hook `prompt: ro` (or `rw` to allow a rewrite) |
| `policy.send_user: true` | hook `user: ro` |
| `route: script` (embedded Rhai) | removed; write a `kind: hook` plugin |
| `auth.mode: token` | `auth.chain: [keys]` with minted keys ([static token auth](#1-static-token-auth-authclient_tokens--busbar_client_token--signed-minted-keys)) |
| `auth.mode: none` | `auth.chain: []` |
| `auth.mode: passthrough` | `auth.chain: []` and `pools.upstream_credentials: passthrough` |

A pool may name several gates; they run together, any reject wins and restrictions intersect.

---

### From 1.4.x (1.5.0)

1.5.0 redesigned config, identity and cost.

#### 1. Static token auth: `auth.client_tokens` / `BUSBAR_CLIENT_TOKEN` → signed minted keys

The static-token allowlist is **removed**. The `tokens` / `static-tokens` module and
`auth.client_tokens` no longer authenticate anyone. Data-plane auth is now the built-in `keys`
module (Busbar-signed, expiring virtual keys minted over the Admin API) plus any `kind: auth` IdP
plugins.

**Before (1.4.x):**

<!-- config-check: historical -->
```yaml
auth:
  chain: [tokens]
  client_tokens: [ "${BUSBAR_CLIENT_TOKEN}" ]
```

**After (1.5.3):** the operator credential is a NAMED identity-provider definition, referenced by
bare name. (1.5.0 wrote it inline in `admin_auth:`; 1.5.3 retired the inline form. See
[the 1.5.3 config grammar lock](#the-153-config-grammar-lock) below.)

This 1.5.3 example uses a token reference. In 1.6, use the [operator credential digest](#operator-credential).

<!-- config-check: historical -->
```yaml
identity-providers:
  admin-tokens: { module: admin-tokens, token: { env: BUSBAR_ADMIN_TOKEN } }

auth:
  chain: [keys]                                    # the built-in signed-key verifier
  admin_auth: [admin-tokens]                       # a bare PROVIDER NAME
```

Mint a key with `POST /api/v1/admin/keys` (the signed token is returned once) and roll the new
tokens out to callers; the old `BUSBAR_CLIENT_TOKEN` secrets are dead. The operator credential that
guards the Admin API is the built-in `admin-tokens` module, whose `token` is a secret reference
(`BUSBAR_ADMIN_TOKEN` by convention). See [admin-api.md](admin-api.md) for minting.

---

#### 2. Hooks: the top-level `hooks:` registry + built-in `socket`/`webhook` transports → `kind: hook` plugins

The 1.4.x `hooks:` REGISTRY block is **gone**, and the built-in `socket`/`webhook` hook transports
are retired. A hook is now a signed `kind: hook` plugin and requires `plugins.enabled: true`. For the
HTTP-sidecar case (out-of-process forwarding), use the first-party `busbar-hook-webrequest` plugin.

**Before (1.4.x):** a registry entry carrying a built-in transport.

<!-- config-check: historical -->
```yaml
hooks:
  pii-guard:
    kind: gate
    webhook: https://sidecar.internal/pii
    prompt: ro
pools:
  smart:
    hooks: [pii-guard]
```

**After (1.5.3):** the top-level `hooks:` key is back, but as a **named-DEFINITION map** whose
entries name a `module:` (never a `socket:`/`webhook:` transport) and are referenced by bare name.
(1.5.0 briefly used an INLINE plugin ref in the pool list instead; 1.5.3 retired inline instances, so
write the definition map. Busbar tells the two top-level `hooks:` shapes apart by shape, not by
presence: a legacy registry entry still loud-fails at boot.)

```yaml
plugins: { enabled: true, dir: /etc/busbar/plugins }

hooks:
  pii-guard:
    module: webrequest
    settings: { url: "https://sidecar.internal/pii" }
    kind: gate
    prompt: ro

pools:
  smart:
    hooks: [pii-guard]                             # a bare NAME, exactly as in 1.4.x
```

The `global:` / `default:` flags on a hook are gone. The two bare-name lists (the reserved all-pools
`pools.hooks:` and a pool's own `hooks:`) subsume them. See [hooks.md](hooks.md) and
[plugins.md](plugins.md).

---

#### 3. Governance: the `governance:` block → `groups:`, `rate_card`, `per_request_fee`, `store`

The `governance:` block dissolved; its contents moved to owning top-level keys:

| 1.4.x | 1.5.0 |
|---|---|
| `governance.budget_groups` | `groups:` (the generic limit tree, described below) |
| `governance.rate_card` | top-level `rate_card:` |
| `governance.price_per_request_cents` | top-level `per_request_fee:` |
| `governance.price_per_1k_tokens_cents` / member `cost_per_mtok` | `rate_card:` is the only cost source (`busbar-migrate` synthesizes card entries) |
| `governance.store` / `governance.db_path` | `store: { module, settings }` |
| `governance.admin_token` | the `admin-tokens` module's `token` secret reference |
| `governance.rate_sweep_interval` / `usage_flush_interval_ms` | `advanced:` |
| `governance.enabled` / `governance.budget_on_store_error` | removed (governance is always-on; admission never touches the store) |

Governance has no on/off switch in 1.5.0: it is inert until keys exist. Spend is derived from a
token ledger × the `rate_card` at read time; nothing dollar-shaped is stored.

#### 1.5.2: the admin token no longer gates the data plane

Data-plane admission is now decided **solely** by the shape of `auth.chain` (see
[configuration.md](configuration.md#auth) → "Three orthogonal axes"). The operator admin token
(`auth.admin_auth`) gates only `/api/v1/admin/*`. Two behavior changes fall out:

- **`chain: []` + an admin token** now means **open (anonymous) relay + protected admin API**, the
  previously-inexpressible "admin-managed box, anonymous inference" posture. Before 1.5.2, setting an
  admin token silently forced a virtual key onto **every** data-plane request, overriding the empty
  chain. Deployments that set an admin token but named **no** data-plane chain change from
  "vkey-required" to "open relay". Add `keys` to `auth.chain` if you intended the data plane to
  require a virtual key.
- **`chain: [keys]` with no usable admin mint path is now a boot error** (previously it booted as a
  silent open relay that admitted anonymously). Provide a mint path: an `admin_auth` `admin-tokens`
  entry with a `token:`, an admin module granting `mint`/`full`, or (dev only) an explicit open
  `admin_auth: []`.

The idle-RAM property is preserved: with no `keys` in the chain and no minted keys, the store stays
idle. A durable store that still holds keys while `auth.chain` does not name `keys` now logs the
inert-keys advisory (recomputed from the chain shape, not the admin token).

---

#### 4. Per-key limits → the `groups:` limit tree

The per-key cap fields are **removed** from mint, `PATCH`, the store schema, and key metadata:
`rpm_limit`, `tpm_limit`, `max_budget_cents`, `budget_period`. A **key is pure auth**; every limit
lives on the `group` the key is bound to.

```yaml
# 1.5.0: limits live on a group, keys bind to it
groups:
  search-team:
    limits:
      - { requests: 300, per: minute }
      - { tokens: 500000, per: minute }
      - { budget: 20000, per: month }
```

A group is `{ parent?, enabled, limits: [...], child_default? }`, forming an acyclic chain;
admission walks the chain up through `parent` and ANDs every limit. A budget derives at check time
from the token ledger × the current `rate_card` + the flat `per_request_fee`. Mint a key with
`group: search-team` to enforce these. See
[Configuration → `groups`](configuration.md#groups).

---

#### 5. Store: durable backends are signed plugins; `memory` is the compiled-in one

In 1.5.x the store defaulted to `memory`, the compiled-in **ephemeral** RAM store (keys, usage, audit
reset on restart). Every durable backend (`sqlite` / `postgres` / `valkey`) is a signed plugin
tarball loaded through `plugins`, so it requires `plugins.enabled: true` and the tarball in
`plugins.dir`.

```yaml
# 1.5.0
plugins: { enabled: true, dir: /etc/busbar/plugins }
store:
  module: postgres                                 # or sqlite / valkey, or memory
  settings: { url: "postgres://user:pass@host/busbar" }
```

> **Renamed in 1.5.3 (the only place these words still appear):** the first-party Redis-protocol store plugin is now **Valkey**. `store.module: redis` → `valkey`, artifact `busbar-store-redis-*.tar.gz` → `busbar-store-valkey-<ver>-<target>.tar.gz`, manifest name `busbar-store-redis` → `busbar-store-valkey`. `busbar-migrate` rewrites the module for you and boot loud-fails on the old spelling; install the renamed tarball, and leave your `settings.url` alone (`redis://` / `rediss://` is the driver's URL scheme, not a Busbar name). Any `plugins.min_versions` / pinned version floor keyed by the OLD name no longer applies. Re-pin it under the new name if you rely on it.

See [Configuration → `store`](configuration.md#store) and [plugins.md](plugins.md).

---

#### 6. TLS: `cert_file` / `key_file` / `client_ca_file` → secret references

The plaintext path keys are gone. Each TLS field (`cert`, `key`, `client_ca`) is now a **secret
reference**, taking `{ file: /path }`, `{ env: VAR }`, or `{ module: <secret-plugin>, settings:
{...} }`. The same shape applies to `admin_tls`.

**Before (1.4.x):**

```yaml
tls:
  cert_file: /etc/busbar/tls/fullchain.pem
  key_file:  /etc/busbar/tls/privkey.pem
  client_ca_file: /etc/busbar/tls/ca.pem
```

**After (1.5.0, unchanged in 1.5.3):**

```yaml
tls:
  cert: { file: /etc/busbar/tls/fullchain.pem }
  key:  { file: /etc/busbar/tls/privkey.pem }
  client_ca: { file: /etc/busbar/tls/ca.pem }
```

See [Configuration → `tls`](configuration.md#tls) and [Inbound TLS and mutual TLS](tls.md).

---

#### 7. Provider credentials: `api_key_env:` → `api_key: { env: VAR }`

Every secret in config is now a reference; there are no `*_env` suffix fields. A provider's
credential moves from `api_key_env` to a secret reference under `api_key`.

**Before (1.4.x):**

<!-- config-check: historical -->
```yaml
providers:
  openai:
    api_key_env: OPENAI_KEY
```

**After (1.5.0, unchanged in 1.5.3):**

```yaml
providers:
  openai:
    api_key: { env: OPENAI_KEY }                   # or { file: /path } / { module: <secret-plugin> }
```

The same conversion applies to `auth.signing_key` and the admin token. See
[Configuration → `providers`](configuration.md#providers).

---

#### 8. Retired config aliases

Along with the above, these one-name-each renames are enforced (unknown keys fail boot):

| 1.4.x alias | 1.5.0 canonical |
|---|---|
| `auth.mode` | `auth.chain` / `pools.upstream_credentials` (1.5.3) |
| member `target` | member `model` |
| `window_s` | `window_secs` |
| `n` (breaker) | `consecutive_n` |
| `deadline_secs` | `timeout_secs` |
| `cap` (failover) | `max_hops` |
| `otlp_endpoint` | an `export:` instance with `module: otlp` (1.5.3) |

---

---

### From 1.5.0 (1.5.1)

1.5.1 is a small, targeted breaking change on top of 1.5.0: **busbar no longer auto-generates a
signing key at boot.**

#### What changed, and why

In 1.5.0, if `auth.signing_key` was absent, busbar generated an ed25519 secret on first boot and
wrote it to `busbar-signing.key` (mode `0600`) beside the config file. That write-on-first-boot
behavior boot-loops any deployment where the config directory is a read-only mount (the common case
for config delivered via a container image, a ConfigMap, or a read-only bind mount): busbar fails
the write, exits, and, because nothing was persisted, tries to generate and write the key again on
the very next boot, forever, with a Permission-denied error that doesn't obviously point at the
signing key as the cause.

1.5.1 removes the auto-generation entirely. `auth.signing_key` is now a plain secret **reference**
like any other (`{ env: VAR }` / `{ file: /path }`). Busbar only ever resolves it, never creates it.

#### Do you need to do anything?

Only if your deployment verifies busbar-signed keys, i.e. `auth.chain` names the built-in `keys`
module. If it does, and `auth.signing_key` was relying on the old auto-generated
`busbar-signing.key`, you must now generate and provide the key explicitly. `config_validate` fails
closed at `--validate`/boot with an actionable error if `keys` is in the chain and
`auth.signing_key` is unset.

If `auth.chain` never names `keys` (no signed-token verification), nothing changes for you.

#### Migration steps

1. Generate a key. `--generate-signing-key` has zero side effects: it mints a fresh ed25519 secret
   from the OS RNG and prints it; it does not write any file or touch your config.

   ```sh
   busbar --generate-signing-key > /run/secrets/busbar-signing.key
   ```

   (The 64-hex-char secret goes to stdout only, so it's safe to redirect straight to a file; guidance
   goes to stderr and never contains the secret.)

2. Point `auth.signing_key` at it:

   Before (1.5.0, implicit; no `auth.signing_key` set, so busbar generated one on first boot):

   ```yaml
   auth:
     chain: [keys]
   ```

   After (1.5.1 and later, explicit):

   ```yaml
   auth:
     chain: [keys]
     signing_key: { file: /run/secrets/busbar-signing.key }   # or { env: BUSBAR_SIGNING_KEY }
   ```

3. If you already have an existing `busbar-signing.key` file that busbar auto-generated under
   1.5.0, you can keep using it. Copy or mount its bytes to wherever you now point
   `auth.signing_key`, so upgrading doesn't invalidate outstanding minted keys. There's nothing
   special about a freshly-generated key versus the old auto-generated one; both are just 32
   raw bytes (or 64 hex chars) of ed25519 secret material.

#### Fleet note

`auth.signing_key` is a **shared secret**: every node that verifies busbar-signed keys must resolve
the exact same bytes, or nodes will reject each other's tokens. Generate the key **once**, then
distribute that same value to every node in the fleet (a shared secrets file, the same env var
sourced from a central vault, etc.). Do not run `busbar --generate-signing-key` separately on each
node. Rotating the key revokes every outstanding key fleet-wide, since every node stops being able to
verify tokens signed with the old secret.

---

### From 1.5.2 or older (1.5.3)

1.5.3 is the **break-once config-stability release**. Two independent changes ship in it: a
**grammar lock** (breaking, mechanical, migrated for you) and a **config consolidation** (soft,
env-var deprecations). After 1.5.3 the config grammar is frozen and additive-only for the rest of 1.5.x.

#### The 1.5.3 config grammar lock

One pattern replaces several ad-hoc ones: **every plugin-instance kind is a top-level NAMED
DEFINITION map (`name → {module, settings, …}`) and is REFERENCED BY BARE NAME everywhere else.**
Define once, reference many; the name is the instance, `module:` is which plugin backs it. Built-ins
(`keys`, `admin-tokens`, `cheapest`) are referenced bare and need a definition entry only when they
carry config.

Every change below is detected at boot: an un-migrated config **refuses to start**, naming the
retired key AND its new home. `busbar-migrate` rewrites all of them.

| Retired in 1.5.2 and earlier | 1.5.3 |
|---|---|
| top-level `global_hooks:` (a list of inline hook instances) | the top-level `hooks:` DEFINITION map + the reserved all-pools `pools.hooks: [names]` attach list |
| an inline hook instance in any `hooks:` list | a `hooks:` definition entry, referenced by bare name |
| an inline identity provider under `auth.chain:` / `auth.admin_auth:` | an `identity-providers:` definition entry, referenced by bare name |
| `auth.methods:` | the matching `identity-providers:` definition (`settings:` + `browser_login:` are per-provider) |
| `auth.modules:` | the top-level `identity-providers:` map |
| `auth.upstream_credentials:` | `pools.upstream_credentials:` (the all-pools default) + a per-pool override |
| the whole `observability:` block, incl. `otlp_url` / `otlp_endpoint` | an `export:` instance with `module: otlp` and `settings.url` |
| `observability.request_log_webhook_url`, `max_inflight_webhook_deliveries`, `webhook_delivery_timeout_secs` | an `export:` instance with `module: request-log-webhook` and `settings.url`, `settings.max_inflight_deliveries`, `settings.delivery_timeout_secs` |
| `observability.emit_server_timing` | `advanced.response_headers.server_timing` |
| the top-level `metrics:` block (`buffer_seconds`, `key_gauge_limit`) | an `export:` instance with `module: prometheus`, the same names under `settings` |
| a type-keyed `export:` block (`export.prometheus: { settings: … }`) | a named instance (`export.metrics: { module: prometheus, settings: … }`) |
| the `generic-webhook` exporter | `request-log-webhook` |
| `admin_insecure: true` | `admin_require_mtls: false`. **INVERTED**, so the safe posture is what an omitted key gives you |
| a tap's single-valued `at: route` / `attempt` / `completion` | a hook's `phase:` **LIST**: `candidate` / `routing` / `response` (plus `request`) |

`observability.otlp_url: null` was how the shipped example spelled "tracing off". Drop it rather than creating an `otlp` instance without a URL: `settings.url` is required.

**Before (1.5.2):**

<!-- config-check: historical -->
```yaml
admin_insecure: true

global_hooks:
  - { module: busbar-audit-hook, kind: tap, at: completion }

auth:
  chain: [keys]
  upstream_credentials: own
  admin_auth:
    - admin-tokens: { token: { env: BUSBAR_ADMIN_TOKEN } }
  methods:
    oidc: { issuer: "https://idp.example.com/", audience: "busbar" }

observability:
  otlp_url: "http://localhost:4318/v1/traces"
  request_log_webhook_url: "https://logs.example.com/busbar"

metrics:
  buffer_seconds: 60

pools:
  smart:
    hooks:
      - { module: busbar-pii-hook, kind: gate, prompt: ro, on_error: reject }
    members: [ { model: claude-sonnet-4-5 } ]
```

**After (1.5.3):**

This 1.5.3 example uses a token reference. In 1.6, use the [operator credential digest](#operator-credential).

<!-- config-check: historical -->
```yaml
admin_require_mtls: false          # INVERTED; omit it entirely to keep the safe default

identity-providers:
  admin-tokens: { module: admin-tokens, token: { env: BUSBAR_ADMIN_TOKEN } }
  oidc:
    module: oidc
    settings: { issuer: "https://idp.example.com/", audience: "busbar" }
    #                              # per-provider admin ceiling, on the DEFINITION:
    #                              # OMIT max_admin_scope for the most restrictive default
    #                              # (read-only). The only accepted values are `read-only`
    #                              # and `full`.

hooks:                             # define once…
  audit: { module: busbar-audit-hook, kind: tap, phase: [response] }
  pii:   { module: busbar-pii-hook,  kind: gate, prompt: ro, on_error: reject }

export:                            # …a NAMED map: several instances of one module are fine
  metrics: { module: prometheus,          settings: { buffer_seconds: 60 } }
  traces:  { module: otlp,                settings: { url: "http://localhost:4318/v1/traces" } }
  req-log: { module: request-log-webhook, settings: { url: "https://logs.example.com/busbar" } }

auth:
  chain: [keys, oidc]              # bare provider NAMES
  admin_auth: [admin-tokens]

pools:
  hooks: [audit]                   # reserved all-pools attach (LIST → additive)
  upstream_credentials: own        # reserved all-pools default (SCALAR → override)
  smart:
    hooks: [pii]                   # …reference many, by bare name
    members: [ { model: claude-sonnet-4-5 } ]
```

**The two combine rules**, which govern every inherited setting: **LISTS are ADDITIVE**. A pool
fires `pools.hooks` ∪ its own `hooks:`, deduped by name, so a hook named in both fires exactly ONCE
at its first position. **SCALARS OVERRIDE**. A pool's own `upstream_credentials:` replaces the
all-pools default outright. `hooks` and `upstream_credentials` are therefore RESERVED names at the
`pools:` level: a pool may not be called either.

**One deliberate exemption:** in 1.5.5 `secrets:` was keyed BY MODULE, not by instance name. It configures a
secret plugin's `open()`: the delivery path (address, namespace, CA) that is a property of the
module itself, not an instance of one. In 1.6.0 each `secrets:` entry names its plugin with `module:` (the
upgrade writes it from the 1.5.5 key; an entry without `module` is refused). It is the one block that is not a named-definition map, on
purpose.

**Terminology:** "auth module" is now "identity provider" throughout config and docs.

#### 1.5.3 config consolidation

1.5.3 also moves operational config out of environment variables and **into `config.yaml`**, and makes admin-API
config mutability explicit and **durable by default**. 
##### Env var → config.yaml (deprecated since 1.5.3, still honored by 1.5.5; 1.6.0 reads only `BUSBAR_PROVIDERS` and the two upstream flags, and reports each one set)

| Deprecated env var | New home in config.yaml |
|---|---|
| `BUSBAR_PROVIDERS` | `providers_file:` (top-level; relative to config.yaml; default `providers.yaml` next to it), or the `--providers <path>` flag. |
| `BUSBAR_CONFIG_OVERLAY` | `config.overlay.file` |
| `BUSBAR_WORKER_THREADS` | `advanced.worker_threads` |
| `BUSBAR_UPSTREAM_HTTP1_ONLY` | none in this release: the HTTP transport chooses the protocol |
| `BUSBAR_UPSTREAM_H2_PRIOR_KNOWLEDGE` | none in this release: the HTTP transport chooses the protocol |

`BUSBAR_CONFIG` (which locates config.yaml), secret `{ env: NAME }` references, `RUST_LOG`, and
`TOKIO_WORKER_THREADS` (a standard tokio fallback) are unchanged.

```yaml
# before: env
#   BUSBAR_PROVIDERS=/etc/busbar/providers.yaml
#   BUSBAR_CONFIG_OVERLAY=/var/lib/busbar/overlay.json
#   BUSBAR_WORKER_THREADS=4

# after: config.yaml
providers_file: /etc/busbar/providers.yaml
config:
  locked: false
  overlay:
    file: /var/lib/busbar/overlay.json
advanced:
  worker_threads: 4
```

##### Behavior change: durable-by-default config mutation (1.5.x only)

This section and the overlay settings below describe 1.5.5. In 1.6.0 `config:` accepts only `locked`; `config.overlay` is refused.

Before 1.5.3, admin-API config changes were **live-only unless** you set `BUSBAR_CONFIG_OVERLAY`, so a group
or hook provisioned over the API **silently vanished on restart**. Now, with nothing configured, config is
*mutable* and mutations persist to `busbar-overlay.json` next to config.yaml. **No action needed** for the
common (writable config directory) case: your admin-API changes simply become durable.

Two new postures:

- **`config.locked: true`**: an immutable/GitOps deployment. Admin-API config mutations are refused at
  runtime (edit config.yaml + `POST /config/reload` to change config). Set this if you never want runtime
  mutation.
- **Boot invariant**: no snapshot ever carries an overlay backend it cannot durably write. A
  *mutable* config whose `overlay:` is explicitly disabled **refuses to boot**; one whose backend
  path is merely not writable (a read-only mount) **boots with no overlay** and refuses config
  mutations instead.

##### Upgrade action for read-only-config deployments

If your `config.yaml` lives on a **read-only mount** (e.g. `/etc/busbar` mounted read-only, or a read-only
container layer), the default overlay path is not writable. Busbar **still starts and serves traffic**;
it logs a warning and refuses admin-API config mutations, because a change it cannot persist would
silently revert on the next restart. No action is required if that is the posture you want. To change
it, choose one:

1. **Point the overlay at a writable path** (a persistent volume) so runtime mutations are durable:
   ```yaml
   config:
     overlay:
       file: /var/lib/busbar/busbar-overlay.json   # a writable, persistent location
   ```
2. **Declare the deployment immutable**, the natural choice for a GitOps/read-only rollout that never
   mutates config at runtime anyway:
   ```yaml
   config:
     locked: true
   ```

Either resolves the boot refusal. Busbar never silently falls back to the old lose-on-restart behavior.

#### 1.5.3 behavior change: `busbar --validate` resolves secret references

**What changed.** Through 1.5.2, `--validate` checked that a secret reference was well FORMED and
stopped there: a config saying `api_key: { env: ANTHROPIC_KEY }` with `ANTHROPIC_KEY` unset printed
`ok: config valid` and exited `0`. From 1.5.3 it RESOLVES every built-in `env:` and `file:`
reference and exits `1` naming the first one that fails.

**Why.** Exit `0` meant "this config is good", and it was being returned for a config that cannot
serve a single request. Every provider lane in it fails upstream on a missing credential. A gate
whose green result does not distinguish a working deployment from a broken one is not a gate.

**Scope.** Only `--validate` changed.

- BOOT is unchanged (on 1.5.5; 1.6.0 refuses startup for a provider `api_key` that does not
  resolve). An unresolvable reference still logs a warning and Busbar still serves, so no
  running deployment starts failing on upgrade and no restart turns into an outage.
- The admin apply/reload path is unchanged, and still WARNS rather than rejecting. A live config
  change must not be refused for a secret that will resolve on the next deploy.
- References served by a secret PLUGIN are not resolved by `--validate`. Only the built-in `env:`
  and `file:` modules are.

**Upgrade action.** If a CI pipeline runs `busbar --validate` without production secrets present, it
will go red on the first upgraded run. Pick one:

1. **Give the job the references it needs.** This is the honest fix and it is usually cheap, because
   `--validate` only needs the values to EXIST, never for them to be correct. Dummy values are fine:

   ```sh
   # CI: satisfy the references the config names, without shipping real secrets to CI
   export ANTHROPIC_KEY=ci-placeholder
   export OPENAI_KEY=ci-placeholder
   busbar --validate
   ```

   For a `{ file: /path }` reference, write a stand-in at that path, or point the config at one.

2. **Validate a config whose references resolve in CI.** Keep the production config for the deploy
   step and validate a CI variant whose `env:` names are ones your runner sets. This is the right
   shape when the pipeline validates on a runner that legitimately has no access to production
   secret material.

3. **Real secrets in the job** if your CI already has them (an OIDC-federated secrets manager, for
   example). Nothing about `--validate` requires this, but it makes the gate cover the most.

Do NOT work around it by dropping `--validate` from the pipeline. The exit code is now telling you
something true that it used to hide.

---

**Next: [upgrade to 1.6.0](#155-to-160).**
