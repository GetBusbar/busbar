# Busbar diagnostics catalog

Coded diagnostics from busbar carry a stable `BUSBAR-NNNN` identifier (for example in startup/configuration refusals and admin error responses). Not every runtime stderr warning carries a `BUSBAR-NNNN` code or a structured `diag` field. Find a code below for what it means, whether it needs action, and what to do. Keep this page synchronized with `docs/diagnostics.json`.

A plugin that declares its own error numbers writes them as `BUSBAR-<plugin>-NNNN` (for example `BUSBAR-acme-0042`), with the plugin's own name and never in the `diag` field. Those codes belong to the plugin, not to this catalog; core does not vouch for their text.

Codes are grouped by class (the thousands digit).

## 1xxx — Durability & write-through

<a id="durable-writethrough-below-floor"></a>
### BUSBAR-1001 — Durable audit write-through skipped (seq at or below the recovered floor) — RETIRED *(retired)*

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `durable-writethrough-below-floor`

RETIRED. Nothing emits this code: the durable audit log is the journal-backed audit log, whose write, read-back and chain failures report as BUSBAR-2044, BUSBAR-2047 and BUSBAR-2043.

**What to do:** Nothing emits this code. See BUSBAR-2044.

<a id="durable-second-writer-detach"></a>
### BUSBAR-1002 — Durable audit log has another writer — this node detached its durable sink — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `durable-second-writer-detach`

RETIRED. Nothing emits this code: the durable audit log is the journal-backed audit log, whose write, read-back and chain failures report as BUSBAR-2044, BUSBAR-2047 and BUSBAR-2043.

**What to do:** Nothing emits this code. See BUSBAR-2044.

<a id="durable-audit-ring-unreconciled"></a>
### BUSBAR-1003 — Durable audit write-through held — ring not yet reconciled with the durable tail — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `durable-audit-ring-unreconciled`

RETIRED. Nothing emits this code: the durable audit log is the journal-backed audit log, whose write, read-back and chain failures report as BUSBAR-2044, BUSBAR-2047 and BUSBAR-2043.

**What to do:** Nothing emits this code. See BUSBAR-2044.

<a id="durable-audit-writethrough-failed"></a>
### BUSBAR-1004 — Durable audit write-through failed (entry retained in the in-memory ring) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `durable-audit-writethrough-failed`

RETIRED. Nothing emits this code: the durable audit log is the journal-backed audit log, whose write, read-back and chain failures report as BUSBAR-2044, BUSBAR-2047 and BUSBAR-2043.

**What to do:** Nothing emits this code. See BUSBAR-2044.

<a id="durable-audit-backfill-gap"></a>
### BUSBAR-1005 — Durable audit chain has an unrepairable gap (a seq was pruned before it persisted) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `durable-audit-backfill-gap`

RETIRED. Nothing emits this code: the durable audit log is the journal-backed audit log, whose write, read-back and chain failures report as BUSBAR-2044, BUSBAR-2047 and BUSBAR-2043.

**What to do:** Nothing emits this code. See BUSBAR-2044.

<a id="admin-store-operation-failed"></a>
### BUSBAR-1006 — Admin store operation failed (store detail logged server-side)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-store-operation-failed`

An admin API CRUD or read operation against the governance/durable store (or, for a plugin install or removal, the plugins directory) returned an error. busbar answers the admin request with a generic 500, except where the outcome is known: when the Store could not read a key's credential index or record an Idempotency-Key, nothing was done and the answer is a retryable 503 `unavailable`; when a key mint committed but its cache reconciliation failed, the answer is 409 `mutation_applied` with no secret; when the Store did not keep an Idempotency-Key's outcome, the answer already sent stands and a retry is refused as in flight until the claim lapses. The store's own error (which may embed SQL fragments or backend paths) is logged server-side only — the response body carries no store internals. The `operation` field names which call failed.

**What to do:** Investigate the durable/governance store's health and reachability for the named operation. A transient store hiccup self-heals on retry; sustained failures mean the store backend is unhealthy and admin mutations/reads cannot complete.

<a id="admin-store-task-join-failed"></a>
### BUSBAR-1007 — Admin blocking task failed to join (cancelled or panicked)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-store-task-join-failed`

An admin operation ran on a `spawn_blocking` task that failed to join — the blocking closure was cancelled or panicked — so busbar maps it to a generic 500 rather than let a JoinError propagate as an unwrap on the request path. The task is a key store call, a config read, prepare or validation, a plugin catalog scan, inspection or schema read, or the OpenAPI document build; the `operation` field names which. These closures do not panic in normal operation.

**What to do:** Investigate the logged operation (and, for a store call, the store backend) — a panic in a blocking admin task is a bug or a resource failure. Capture the error and file a bug if it recurs; the request was safely failed, not mis-served.

<a id="group-delete-key-read-failed"></a>
### BUSBAR-1008 — Group delete could not read keys to check bindings (admin 500)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `group-delete-key-read-failed`

Deleting a group requires a full key scan to count how many keys are still bound to it, and that store read failed, so busbar answers the admin delete with a generic 500 rather than delete a group with unknown live bindings. No group state was changed.

**What to do:** Investigate the governance store's reachability — the key scan could not complete. Retry the delete once the store is healthy; a transient read error self-heals.

<a id="usage-blocking-task-join-failed"></a>
### BUSBAR-1009 — Admin /usage blocking task failed to join (cancelled or panicked) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `usage-blocking-task-join-failed`

RETIRED. Nothing emits this code: the admin /usage read runs on the async path with no `spawn_blocking` task, so there is no task join that can fail. A store error returned by the read itself still reports as BUSBAR-1006.

**What to do:** Nothing emits this code. See BUSBAR-1006.

<a id="store-inflight-exhausted"></a>
### BUSBAR-1010 — Store in-flight queue exhausted: new store writes are refused until slots free up

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `store-inflight-exhausted`

Every pending-operation slot of this writer is held, so new store commits answer Overloaded and money-path arrivals are refused with DurabilityUnavailable. Emitted when exhaustion starts and again when it ends, with the in_doubt, resolved_uncollected and reconcile counts of the held slots.

**What to do:** store unreachable or slow (in_doubt); a domain not collecting answers (resolved_uncollected, a bug); operator reconciliation pending (reconcile). See the busbar_store_slots gauge.

<a id="store-commit-fenced-in-doubt"></a>
### BUSBAR-1011 — A store commit whose earlier send may have applied was fenced on retry

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `store-commit-fenced-in-doubt`

A slotted commit lost its reply, and its retry found the writer's epoch no longer admitted (the writer was closed, which also deleted its slot rows). Whether the earlier send applied cannot be decided automatically, so the operation is held for reconciliation instead of being assumed either way.

**What to do:** Reconcile the named operation against the store's records before reusing its effects. This follows a writer closure (shutdown, or another node taking over the store writer) while a commit was in doubt.

<a id="store-slot-invariant"></a>
### BUSBAR-1012 — A live store commit was answered STALE: the slot queue invariant was broken

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `store-slot-invariant`

The store reported that a later sequence of this commit's slot was already evaluated. A live attempt holds its slot, so this means the slot was leased twice or the store's slot row is wrong. Nothing was applied by this send; an in-doubt attempt is held for reconciliation.

**What to do:** This is a bug in the slot facade or the store plugin. Capture the log line (writer, slot) and file a bug; reconcile any held operation.

<a id="store-self-fenced-ambiguous"></a>
### BUSBAR-1013 — A self-fenced store commit's readback could not decide whether it applied

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `store-self-fenced-ambiguous`

An administrative commit that can apply at most once lost its reply, and the readback of its witness and predicates could not prove it applied or prove it never will (a record moved past both values, a domain predicate could return to its expected value, or the store refused a predicate that holds). It is held for reconciliation instead of being assumed.

**What to do:** Reconcile the named administrative step (boot registration, writer transition, first start or migration step) against the store before retrying it.

<a id="store-time-guard-inconsistent"></a>
### BUSBAR-1014 — The store answered an inconsistent time-guard failure

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `store-time-guard-inconsistent`

The store reported a time-guard failure whose observation came from another clock authority, or whose time the commit's guard permits, or for a commit with no guard. That is a store fault; retrying would replay the same recorded verdict, so the operation is held for reconciliation.

**What to do:** Check the store plugin and its clock authority. Capture the log line (store, writer, slot, observed authority and time, the guard) and reconcile the held operation.

<a id="readiness-durability-absent"></a>
### BUSBAR-1015 — Not ready: governed admission has no durability journal

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `readiness-durability-absent`

Governance is configured but this process bound its probes without a durability journal, so no governed request could be settled. /readyz answers 503 and GET /info readiness names this reason from the time the probes were bound (since_ms).

**What to do:** Configure the store so the durability journal opens, then restart.

<a id="readiness-journal-refuses-money"></a>
### BUSBAR-1016 — Not ready: the durability journal refuses money-bearing work

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `readiness-journal-refuses-money`

The durability journal refuses to stage spend (the store's in-flight queue is exhausted, or its flush is stalled or over its budget). /readyz answers 503 and GET /info readiness names this reason with the time the refusal began (since_ms).

**What to do:** Check the store's latency and availability; readiness returns once the journal stages again.

<a id="journal-group-refused"></a>
### BUSBAR-1019 — The store refused a journal commit with no effect; the journal waits on it

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `journal-group-refused`

The store refused a group of durability journal records with no effect: nothing was applied, no record is lost or written twice, and the journal sends the same group again on every flush. Until the store accepts it the journal does not advance, and once its flush has stalled past the stall limit money-bearing work is refused (BUSBAR-1016). The line names the node; the kind of refusal (size: the encoded commit request is larger than the request bound the store declares, so it was not sent; refused: the store refused it, for example a store instance that accepts less than the bound it declares; overloaded: the store was busy or not attached; fenced or stale: this writer's authority or its queue slot moved); the bound the store declares (declared); the encoded size of the refused request (encoded); the runs in the group; and how many groups were refused since the journal opened (refused). It is reported once per run of refusals; the next group the store applies re-arms it.

**What to do:** For size or refused, the store must accept every request up to the bound it declares: raise the store's request size limit, or correct the bound its plugin declares. For overloaded, check the store's health and availability. For fenced, another writer took over this dataset; see the store's writer lines. If it repeats and the stall does not clear, keep the log lines and the store as evidence.

<a id="node-identity-unreadable"></a>
### BUSBAR-1049 — The node's persisted identity does not read (boot refuses to start)

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `node-identity-unreadable`

The node keeps its stable identity in the file `node-identity` in its data directory (`BUSBAR_DATA_DIR`), written at its first boot and read at every later one; the audit chain is named by the stable identity, so a restart continues it. The file exists but is not one this build wrote (wrong size, wrong header or a failed check), cannot be read, or could not be written at the first boot. Minting a new identity in its place would start a second chain for the same node and hide where the first one ended, so the boot REFUSES to start. The file is left as found.

**What to do:** Restore the file from the node's backup and restart. If the node's identity is truly lost, delete the file to start this node as a new node: its earlier audit chain then ends where it ended and is not continued. A file that could not be written points at the data directory's permissions or disk. This is a deliberate boot refusal, not a crash.

<a id="node-identity-forked"></a>
### BUSBAR-1056 — Another live process already runs as this node (boot refuses to start)

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `node-identity-forked`

At boot each process claims its stable node identity in the Store, in the same commit that allocates its incarnation. The claim is held by another incarnation of the same identity that has not stopped and whose lease is unexpired: two processes are running as one node, which would fork its audit chain, so this boot REFUSES to start. The usual cause is a copied data directory (`BUSBAR_DATA_DIR`), such as a cloned volume or image that carries the `node-identity` file. A process of this node that crashed holds its claim until its lease runs out (9 seconds). The claim is also held by every lease renewal: a running process that stalled past its lease while another incarnation claimed its identity finds this at its next renewal and stops as fenced with this code.

**What to do:** Give every node its own data directory: on a cloned volume, delete the copied `node-identity` file so this node mints its own identity. If the previous process of this node has just crashed, restart after its lease runs out. This is a deliberate boot refusal, not a crash.

<a id="node-id-invalid"></a>
### BUSBAR-1058 — node.id is not a node id (configuration refused)

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `node-id-invalid`

`node.id` names this node's stable identity, the one it keeps across restarts; the audit chain is named by the stable identity, so a restart continues it. It takes 1 to 63 characters of lowercase letters, digits and `-`, and starts and ends with a letter or a digit. The prefixes `node_` and `nid_` are reserved for the identities the engine generates (a boot's incarnation, a minted stable identity), so an operator id never reads as one, and `admin`, the closed audit chain a 1.5.5 store carried, is refused too. The configuration is refused at `--validate`, at startup and by the admin document edit; the message quotes the value and says which rule it breaks.

**What to do:** Write node.id within the grammar, for example `node: { id: edge-1 }`, or remove it to keep the identity the node's data directory holds.

<a id="node-id-mismatch"></a>
### BUSBAR-1059 — node.id differs from the identity the data directory keeps (boot refuses to start)

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `node-id-mismatch`

The node keeps its stable identity in the file `node-identity` in its data directory (`BUSBAR_DATA_DIR`): minted at its first boot, or the configured `node.id` when one was set then. This boot's `node.id` names a different identity than the kept one, either because the data directory belongs to another node or because `node.id` was changed between boots. Running under the configured id would start a second audit chain for this node, and rewriting the kept identity would hide where the first one ended, so the boot REFUSES to start. The configuration never wins over the kept identity and the file is left as found. The message names both identities.

**What to do:** Remove node.id, or set it to the kept identity the message names, to boot as this node. If this data directory belongs to another node, point BUSBAR_DATA_DIR at the data directory of the node node.id names. To give the node a new identity on purpose, start it on a new data directory: its earlier audit chain then ends where it ended. This is a deliberate boot refusal, not a crash.

## 2xxx — Audit chain

<a id="audit-chain-verify-failed"></a>
### BUSBAR-2001 — Durable audit chain failed hash-chain verification at boot (tamper evidence) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `audit-chain-verify-failed`

RETIRED. Nothing emits this code: a durable audit log that fails hash-chain verification reports as BUSBAR-2043.

**What to do:** Nothing emits this code. See BUSBAR-2043.

<a id="plane-task-chain-verify-failed"></a>
### BUSBAR-2041 — Per-task provenance chain failed hash-chain verification on restore (tamper) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-task-chain-verify-failed`

RETIRED. Nothing emits this code: the engine keeps no plane task store.

**What to do:** Nothing emits this code.

<a id="plane-calllog-chain-verify-failed"></a>
### BUSBAR-2042 — Plane per-call records failed hash-chain verification on restore (tamper evidence) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-calllog-chain-verify-failed`

RETIRED. Nothing emits this code. It reported a principal's persisted plane per-call records that did not verify against their own hash chain at boot (tamper evidence); they were restored and the chain resumed from the broken tail.

**What to do:** Nothing emits this code. The per-call log is a plane's declared chained record kind, appended and resumed by the host's generic journal; a chain that does not verify from its stored tail is BUSBAR-2048.

<a id="plane-auditlog-chain-verify-failed"></a>
### BUSBAR-2043 — Admin audit records failed hash-chain verification on restore (tamper evidence)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-auditlog-chain-verify-failed`

The persisted admin audit records were read at boot through the durable journal seam but do NOT verify against their own hash chain, which is tamper evidence. They are still restored and the chain resumes from the broken tail, because refusing here would convert a detection control into a deletion primitive — anyone able to write to the store could delete audit history by corrupting one record.

**What to do:** Treat the durable governance store as compromised until explained: capture it for forensic review before it is overwritten, then restore from a trusted backup once the cause is understood.

<a id="plane-auditlog-write-failed"></a>
### BUSBAR-2044 — Admin audit record could not be written through the durable journal seam (evidence lost) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-auditlog-write-failed`

RETIRED. Nothing emits this code: the admin audit queue has no dropping path. A row its bound refuses is held by its owner, in order, or the operator mutation is refused 503 audit_unavailable before it acts; each refusal counts in busbar_audit_queue_refusals_total and raises the coalesced audit.backpressure event.

**What to do:** Nothing emits this code. Watch busbar_audit_queue_refusals_total and the audit.backpressure event; a sustained rate means the store is not keeping up with audit appends.

<a id="plane-calllog-row-unreadable"></a>
### BUSBAR-2045 — Persisted plane per-call record could not be decoded on restore (skipped, not dropped) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-calllog-row-unreadable`

RETIRED. Nothing emits this code. It reported a persisted plane per-call record that could not be decoded at boot and was counted and skipped rather than abort the whole restore.

**What to do:** Nothing emits this code. The per-call log is a plane's declared chained record kind, appended and resumed by the host's generic journal; a chain that does not verify from its stored tail is BUSBAR-2048.

<a id="plane-journal-row-unreadable"></a>
### BUSBAR-2046 — Persisted journal record could not be reframed on restore (skipped, not dropped)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-journal-row-unreadable`

A scoped journal record could not be reframed at boot — a body from a store format no released build wrote, or a corrupt row. It is COUNTED and SKIPPED per-record rather than allowed to abort the whole rehydrate (which would drop every OTHER scope's working set), but the skip is reported here so a silently lost evidence row is never invisible. Usually an engine-version mismatch or a corrupt store.

**What to do:** Note the scope. If many rows are unreadable, suspect a store format mismatch after an upgrade or downgrade; capture the durable governance store for review.

<a id="plane-audit-row-unreadable"></a>
### BUSBAR-2047 — Persisted admin audit record could not be decoded on restore (skipped, not dropped)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-audit-row-unreadable`

A persisted admin audit record could not be decoded at boot on the neutral `plane_records` path — a body from a store format no released build wrote, or a corrupt or tampered row. It is COUNTED and SKIPPED per-record rather than allowed to abort the whole restore, but the skip is reported here so a silently lost evidence row on this tamper-evidence surface is never invisible. On the admin audit log an undecodable row may be tamper evidence, not merely a format mismatch.

**What to do:** Treat the durable governance store as suspect: if rows are unreadable on a store a released build wrote, capture it for forensic review before it is overwritten and restore from a trusted backup once the cause is understood.

<a id="plane-journal-resume-chain-broken"></a>
### BUSBAR-2048 — A plane journal scope failed hash-chain verification on resume (tamper evidence)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-journal-resume-chain-broken`

A plane journal scope that had been evicted from the in-memory cache was read back from the durable store to take its next record, and the persisted tail does NOT verify against its own hash chain, which is tamper evidence surfaced at runtime rather than at boot. The chain resumes from the broken tail and the write is not refused, because refusing here would convert a detection control into a deletion primitive.

**What to do:** Treat the durable governance store as compromised until explained: capture it for forensic review before it is overwritten, then restore from a trusted backup once the cause is understood.

<a id="audit-stamp-failed"></a>
### BUSBAR-2049 — The audit notary could not stamp a page (lines stay durable and linked)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `audit-stamp-failed`

The background audit notary signs the newest audit line fingerprint every audit.seal_every milliseconds, and that one stamp vouches for every line before it. It could not, and the field reason says why: its signer failed or timed out three times in a row or gave an invalid signature (reason=signer), or its signer thread exited (reason=signer_panic); the store refused or did not confirm the staged stamp, or the final page at shutdown was not staged (reason names the journal error); journal staging closed before the notary stopped (reason=closed); the journal failed for this process (reason names it), or the notary task itself stopped (reason=panic). At boot, the Bootstrap signer that signs restart pages, break notices and checkpoints exited or was not handed over (reason=bootstrap_signer_panic, live pages stay blocked), a restart page or break notice could not be signed (reason=signer), boot signing or its confirmation keeps failing (live pages stay blocked meanwhile), or this boot's original audit receipts could not be certified. The notary's cut of an Ephemeral journal (which drops rows its stamps already cover) was refused, keeps going undecided, or its task ended (reason=truncate): an undecided cut is re-driven, otherwise cuts stop for this process and the journal keeps its rows. Requests are not affected and every line is still durable and linked; only the stamp is missing. Stamping resumes on its own after a transient failure, with a capped backoff of up to one second, and an Info line follows the first success. If the notary stopped for good, the next busbar process on this host seals the unstamped tail after restart or records a chain break.

**What to do:** Check the field reason. For signer: check the audit signing key or KMS secret plugin. For a journal error, closed or truncate: check the store health (truncate costs only space: the journal keeps rows it could have dropped). For panic, signer_panic or bootstrap_signer_panic: restart the process when convenient and report the log; until then lines are unstamped but durable.

<a id="audit-notary-stalled"></a>
### BUSBAR-2050 — Audit lines have gone unstamped for too long

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `audit-notary-stalled`

The oldest audit line no stamp covers yet is older than the alert threshold (ten times audit.seal_every, at least one second). The notary is backing off a failing signer or store, or it has stopped. Lines are durable and linked; a crash now leaves a longer unstamped tail for the next process on this host to seal or report.

**What to do:** Look for BUSBAR-2049 just before this line and act on its reason. The gauge audit_unstamped_age_ms shows the current age.

<a id="terminal-audit-stage-failed"></a>
### BUSBAR-2051 — A request terminal audit original could not be staged

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `terminal-audit-stage-failed`

The journal refused the terminal audit original before native confirmation. The request fails instead of reporting success without its audit evidence; a response already being sent terminates with an error. The journal and audit chain positions do not advance for the refused original. The counter busbar_audit_stage_failures_total counts these failures.

**What to do:** Check store availability and journal custody pressure. A closed journal can also indicate shutdown. Do not assume an upstream operation was undone when its terminal audit failed.

<a id="export-loss-observed"></a>
### BUSBAR-2052 — An exporter first observed lost delivery or failed evidence

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `export-loss-observed`

The exporter retained its first delivery-loss, capture-refusal or audit-integrity failure for transfer to native audit custody. This warning is emitted once per logical instance. Later observations still update their distinct counters. Held ciphertext is not lost delivery.

**What to do:** Check the exporter destination, admission and audit availability. Inspect the export counters for current counts. This warning does not mean that native audit has confirmed the first-loss record.

<a id="export-loss-unconfirmed"></a>
### BUSBAR-2053 — Exporter loss evidence remains unconfirmed or a producer reported after quiescence

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `export-loss-unconfirmed`

The observer could not yet confirm its retained first-loss evidence, or an exporter called it after shutdown observation intake closed. The original remains retained; an accepted native audit original is never replaced by a retry. Shutdown cannot report successful observation settlement while evidence or a late callback is unresolved.

**What to do:** Restore native audit availability and allow settlement within the existing shutdown budget. A callback after producer quiescence indicates a runtime lifecycle defect. Preserve stderr and the incomplete-shutdown report.

<a id="audit-sealed-after-restart"></a>
### BUSBAR-2054 — An unstamped audit tail was sealed after a restart

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `audit-sealed-after-restart`

A busbar process stopped before its audit notary stamped its last lines. On restart, the node itself (same holder) or the next process on the same host walked the links from the last valid stamp to the tail, found them intact and no longer than any crash leaves, and signed one after_restart page over exactly those lines with the deployment key. The verifier reports such pages under restart_sealed, apart from live pages, with the sealer node and the down interval.

**What to do:** None: this is the designed outcome of a crash. Look for the crash itself (exit code, kill, host restart) if it was not expected.

<a id="audit-chain-broken-at-boot"></a>
### BUSBAR-2055 — An audit chain is broken after its last valid stamp; the tail is recorded, never sealed

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `audit-chain-broken-at-boot`

On restart the walk from a node's last valid audit stamp to its tail failed: a line does not link or hash (link, sequence, digest), a body does not decode (decode), a stamp failed its own check (stamp), a legacy line carries no signature (unsigned), the tail has no stamp of this node on this host (unanchored), it follows a clean-shutdown page (after_final), it is longer than any crash leaves (span), the walk ran out of budget (budget), or a fenced node has no seal row (unsealed_fenced). A signed break notice records the node, the last good line and the unsealed range; no stamp vouches for those lines. Boot continues.

**What to do:** Treat the named lines as unauthenticated until explained: compare the store with a backup or the export of earlier audit pages. The fields node, last_good, unsealed_from, unsealed_to and reason locate the damage.

<a id="audit-predecessor-refused"></a>
### BUSBAR-2056 — A crashed predecessor on this host was not sealed

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `audit-predecessor-refused`

The start-up predecessor sealer found a node on this host that it may not seal: the process has no host name (host_unknown), the node's host or archive row does not match its id reservation (assignment), its last stamp names another host (foreign_host), its liveness at this process's start cannot be shown (sibling_unknown), its seal row does not verify (seal_row_invalid), its records use a recipe this build cannot read (recipe_unsupported), or a step failed for good (permanent). No seal outcome was written for it; any completed writer fence remains in force, and its tail stays reported as unauthenticated, and the next process on the host retries it.

**What to do:** For host_unknown, set HOSTNAME to a value unique to the machine. For assignment or seal_row_invalid, treat the store as tampered until explained. For the rest, check the store and start the next process on the host.

<a id="audit-predecessor-seal-failed"></a>
### BUSBAR-2057 — Sealing a crashed predecessor is failing and is retried

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `audit-predecessor-seal-failed`

A step of sealing a crashed predecessor's audit tail (fence, tail read, sign or seal write) failed or did not answer within one second. The step is retried on a capped backoff of up to one second, and a write is never dropped mid-flight. An Info line follows once the node is sealed.

**What to do:** Check the store's health and the audit signing key. If the process stops first, the next process on the host seals the node.

<a id="audit-amend-class-unknown"></a>
### BUSBAR-2059 — An amendment record names a class this build does not know

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `audit-amend-class-unknown`

At boot the amendment chain was read back from the store and a record names an amendment class (the word after its hashes) that this build does not know. The record is never taken into the amendment run, and neither is anything that links after it: they are set aside and named in the restart findings. Boot continues. In a rolling upgrade a newer release writes classes an older one cannot read; otherwise the record was damaged or written by something that is not busbar.

**What to do:** If any node in the deployment runs a newer busbar, upgrade this node (https://getbusbar.com/download). If every node runs this release, treat the amendment chain as tampered until explained: capture the store for forensic review before it is overwritten, then restore from a trusted backup.

<a id="durability-stalled"></a>
### BUSBAR-2060 — Records have not been committed for longer than the stall limit; requests that need a record are refused

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `durability-stalled`

Two writers commit once every advanced.usage_flush_interval_ms: the audit flusher (what every core handed over) and the node's money writer (its batch of accrued spend and metering). The stall limit is the larger of two seconds and three flush intervals. Raised by the audit flusher when its last successful commit is older than the stall limit, or the node's journal failed: until a commit succeeds, a request that would create a record (a metered request, an administrative request) is answered 503 with the code durability_unavailable and readiness reports not ready; a health check keeps answering. Raised by the money writer when money has waited unsaved for longer than the stall limit with no batch committed: until a batch commits, a request that would create money is answered 503 with the code durability_unavailable. Records and money already handed over are kept and retried at every flush while the process lives. Service resumes by itself when a commit succeeds.

**What to do:** Check the store's health and the field reason. If the store is unavailable, restore it: the engine resumes on its own. If reason names a failed journal, restart the process.

<a id="audit-facts-bounded"></a>
### BUSBAR-2061 — Captured audit facts kept as a bounded record (over the size limit or unserializable)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `audit-facts-bounded`

A running request's audit facts (its identity, operation class, origin, destination, rate card, policy epoch and hooks) are captured with its unit checkpoint when it opens and at each checkpoint, and are kept whole up to 1 MiB (1048576 bytes). Facts over that size, or facts busbar failed to serialize, are never dropped: the unit keeps a bounded record in their place, a JSON object with oversize (or unserializable) set to true, bytes (the full size of the facts; for unserializable facts, the bytes written before the failure) and sha256 (the lowercase hex SHA-256 of those same bytes). The request is never cut for it. Logged once per unit, with the fields unit, kind and bytes.

**What to do:** Nothing is needed for the request, which runs as normal. If it recurs, find what makes the unit's facts large (very many or very long labels or hook facts) and reduce it. Report an unserializable case as a defect.

## 3xxx — Config

<a id="config-overlay-corrupt-refuse-write"></a>
### BUSBAR-3003 — Config overlay unreadable/corrupt on apply (refusing to overwrite)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-overlay-corrupt-refuse-write`

An admin apply tried to read-modify-write the config overlay but found the existing overlay present yet unreadable/corrupt, so busbar REFUSED to overwrite it — a blind overwrite would drop the hook AND group deletion tombstones every section carries and could resurrect a deleted item. This apply was NOT persisted.

**What to do:** Preserve a copy of the existing Store overlay, then repair it or recover a known-good backup before re-applying. Check that the recovered overrides and deletion tombstones are intact. Remove the overlay only deliberately after reconciling the lost overrides and tombstones against config.yaml: removal can resurrect deleted hooks or groups. Until recovery, admin config mutations are refused rather than persisted.

<a id="config-overlay-version-too-new-rmw"></a>
### BUSBAR-3004 — Config overlay written by a newer busbar on apply (refusing to overwrite)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-overlay-version-too-new-rmw`

An admin apply found the config overlay was written by a NEWER busbar than this binary, so busbar REFUSED to overwrite it: this binary cannot represent everything the newer overlay holds, and a write would silently discard whatever it does not understand. This apply was NOT persisted.

**What to do:** Apply config mutations from a busbar at least as new as the one that wrote the overlay, or roll the overlay back to a version this binary understands. This binary serves on the overlay it can read but cannot persist changes to it.

<a id="config-overlay-corrupt-base-only"></a>
### BUSBAR-3005 — Config overlay corrupt at boot (starting on base config.yaml alone) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-overlay-corrupt-base-only`

RETIRED. Nothing emits this code: busbar no longer fails soft onto base config.yaml when the config overlay is unreadable. An unreadable Store overlay refuses the boot or reload (`config overlay in Store is unreadable`), so no API-applied gate is ever disarmed silently.

**What to do:** Nothing emits this code. Fix, remove or restore the Store overlay, or boot once with `--config-only` to start on config.yaml without it.

<a id="config-overlay-version-too-new"></a>
### BUSBAR-3006 — Config overlay written by a newer busbar (boot refuses to start)

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-overlay-version-too-new`

At boot the config overlay is intact and meaningful but was written by a NEWER busbar than this one. Ignoring it would run without hooks and groups the operator believes are persisted — security gates included — so the boot REFUSES to start rather than silently disarm them. A reload that meets it is refused the same way.

**What to do:** Boot a busbar at least as new as the one that wrote the overlay, or roll the overlay back to a version this binary understands; `--config-only` boots on config.yaml without it. This is a deliberate boot refusal, not a crash — resolve the version mismatch and restart.

<a id="config-overlay-patch-unparsable"></a>
### BUSBAR-3007 — Config overlay patch does not parse (entry not applied)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-overlay-patch-unparsable`

The config overlay holds a named-map patch that, merged against base config, does not produce a definition this binary can parse (it faces the same typed `deny_unknown_fields` parse config.yaml does). busbar drops the entry WHOLE rather than half-apply it, so that named definition is never applied and sits inert in the overlay.

**What to do:** Edit or remove the offending overlay entry (the log names the section and entry), then reload. The operator's stored data is untouched; the entry is simply not applied until it parses.

<a id="config-antidowngrade-floor-invalid"></a>
### BUSBAR-3008 — plugins.min_versions floor is not valid semver (anti-downgrade disarmed)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-antidowngrade-floor-invalid`

A `plugins.min_versions` anti-downgrade floor is not a valid MAJOR.MINOR.PATCH version (e.g. a stray leading `v`). It cannot be satisfied, so the floored plugin is refused, and — more subtly — an operator who believes the anti-downgrade control is armed does not get the protection they configured.

**What to do:** Fix or remove the named `plugins.min_versions` entry so the floor is a bare MAJOR.MINOR.PATCH version. Until then that plugin is refused and the anti-downgrade floor for it is effectively disarmed.

<a id="config-firstparty-floor-invalid"></a>
### BUSBAR-3009 — plugins.first_party_floors floor is not valid semver (plugin refused unconditionally)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-firstparty-floor-invalid`

A `plugins.first_party_floors` floor is not a valid MAJOR.MINOR.PATCH version. It cannot be satisfied, and because a first-party floor REPLACES the binary-version floor, the named plugin is refused UNCONDITIONALLY until this is fixed — a stricter failure than an invalid `min_versions` floor.

**What to do:** Fix or remove the named `plugins.first_party_floors` entry so the floor is a bare MAJOR.MINOR.PATCH version. Until then that first-party plugin is refused on every boot.

<a id="config-member-set-heterogeneous"></a>
### BUSBAR-3010 — Heterogeneous member set (cross-protocol failover may not preserve all features)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-member-set-heterogeneous`

A member set's members span more than one upstream protocol, so cross-protocol failover within the set translates requests and replies via busbar's internal representation (IR) and may not preserve every provider-specific feature. Advisory: the set is valid and serves, but mixed protocols carry a fidelity caveat.

**What to do:** None required if intentional. If a feature is being lost across failover, split the set so each member set is single-protocol, keeping cross-protocol members in a fallback tier rather than the same failover set.

<a id="config-auth-chain-full-scope"></a>
### BUSBAR-3011 — auth.chain entry grants max_admin_scope: full

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-auth-chain-full-scope`

An auth chain entry sets `max_admin_scope: full`, so every principal identified by that module can hold FULL admin authority — the default ceiling is read-only. A security advisory: a compromised or over-broad identity source behind that module becomes an admin-authority source.

**What to do:** Confirm the named module's chain is trusted end to end and that granting full admin to everyone it identifies is intended. Lower `max_admin_scope` (or scope the module's principals) if full admin is broader than needed.

<a id="config-open-admin-mint"></a>
### BUSBAR-3012 — auth.chain names `keys` with an empty admin_auth (refused: no admin credential can mint a key)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-open-admin-mint`

The auth chain names the built-in `keys` verifier while `auth.admin_auth` is explicitly empty. 1.6.0 has no open admin posture, so the config is refused: an empty admin chain identifies no one, and no admin credential could mint a key.

**What to do:** Delete the auth.admin_auth line to use the default chain `[<operator>, keys]`, where `<operator>` is the name of your identity-providers entry for the first-party plugin that states the operator credential (its `module:` is the name that plugin's own documentation gives). Give that entry `settings: {sha256: "<digest>"}`, where `<digest>` is the SHA-256 of your operator bearer secret as 64 lower-case hex characters. To mint a token and its digest: `token=$(openssl rand -base64 32); printf %s "$token" | openssl dgst -sha256 -r | cut -d' ' -f1`. Keep the token as a secret and send it as `Authorization: Bearer` followed by the token. Or list the admin providers you use in auth.admin_auth.

<a id="config-passthrough-unused-apikey"></a>
### BUSBAR-3013 — passthrough provider has a non-empty api_key that is never forwarded (inert config)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-passthrough-unused-apikey`

A provider is configured with a NON-EMPTY api_key while `upstream_credentials` is `passthrough`, under which the upstream key is the caller's own token (or empty), so the configured api_key is NEVER forwarded — it is inert dead config. A legitimate passthrough provider may itself sign each request and need no static key, hence a warning rather than a hard reject.

**What to do:** If you intended static-key gating, use `upstream_credentials: own` (plus an auth chain). Otherwise clear the referenced provider secret so the config reflects that no static key is used on that passthrough provider.

<a id="cli-metadata-blocklist-config-unreadable"></a>
### BUSBAR-3014 — --print-metadata-blocklist printed the built-in denylist only (config unreadable)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `cli-metadata-blocklist-config-unreadable`

`busbar --print-metadata-blocklist` could not parse or env-interpolate config.yaml, so it printed the HARDCODED cloud-metadata denylist ALONE and skipped the operator's `security.blocked_metadata_hosts` additions. The list shown is therefore INCOMPLETE — it omits whatever the config would have added — even though the running gateway (once it boots on a valid config) would enforce the full union.

**What to do:** Run `busbar` (or `busbar --validate`) normally to see the precise parse/interpolation error, fix config.yaml, then re-run the flag to see the full effective denylist. The error itself is not echoed here because it could quote a config value.

<a id="cli-validate-config-invalid"></a>
### BUSBAR-3015 — --validate rejected the config (load, resolve, semantic, or secret-resolution failure)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `cli-validate-config-invalid`

`busbar --validate` ran the exact load → resolve → semantic-validate → strict-secret pipeline boot runs and the config did NOT pass at one of those phases, so it exits non-zero. Because `--validate` mirrors boot, this same config would fail to boot the gateway. The specific phase and offending entries are printed alongside this code.

**What to do:** Fix the reported errors in config.yaml / providers.yaml (a parse/structure error, a cross-reference the resolver rejected, a semantic-validation failure, or an unset required secret) and re-run `--validate` until it reports `ok`.

<a id="cli-list-plugins-config-unreadable"></a>
### BUSBAR-3016 — --list-plugins refused a config that exists but is not readable

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `cli-list-plugins-config-unreadable`

`busbar --list-plugins` found a config file at the resolved path that could not be read, parsed or env-substituted, so it refuses (exit 1) rather than inventory the DEFAULT `plugins:` block (default dir and trust policy), which would describe a directory other than the one the deployment configures. The default block is used only when no config file exists at that path (a bare inventory).

**What to do:** Fix config.yaml so it parses (run `busbar --validate` to see the error) and re-run `--list-plugins`, or point `--config` at the right file.

<a id="config-settings-overlay-unreadable"></a>
### BUSBAR-3017 — Config-settings read found the overlay unreadable/corrupt (reported no root overrides)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-settings-overlay-unreadable`

A `GET /config/settings` read found the persisted config overlay present but unreadable/corrupt, so it returned an EMPTY set of root overrides. Nothing is mutated, but the response cannot be distinguished from a genuine "no overrides set" — the operator's stored single-value overrides may exist on disk yet be absent from this answer.

**What to do:** Preserve a copy of the existing Store overlay, then repair it or recover a known-good backup to restore durable reads. Remove it only deliberately after reconciling the lost overrides and deletion tombstones against config.yaml: removal can resurrect deleted hooks or groups (see BUSBAR-3003). Until recovery, this endpoint under-reports the stored root settings.

<a id="config-settings-overlay-version-too-new"></a>
### BUSBAR-3018 — Config-settings read found a newer-busbar overlay (reported no root overrides)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-settings-overlay-version-too-new`

A `GET /config/settings` read found the config overlay was written by a NEWER busbar than this binary, so — rather than misrepresent fields it cannot parse — it returned an EMPTY set of root overrides. The response cannot be distinguished from a genuine "no overrides set", so stored overrides may exist yet be absent from this answer.

**What to do:** Read config settings from a busbar at least as new as the one that wrote the overlay, or roll the overlay back to a version this binary understands (see BUSBAR-3006 for the boot-time counterpart).

<a id="config-settings-read-task-join-failed"></a>
### BUSBAR-3019 — Config-settings overlay read task failed to join (500 rather than a fabricated 200) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-settings-read-task-join-failed`

RETIRED. Nothing emits this code: `GET /config/settings` reads the Store overlay on the async path with no `spawn_blocking` task, so there is no task join that can fail. An overlay that is unreadable or from a newer busbar when the settings are read reports as BUSBAR-3017 or BUSBAR-3018.

**What to do:** Nothing emits this code. See BUSBAR-3017.

<a id="config-rate-card-all-zero"></a>
### BUSBAR-3020 — All configured usage rates for this lane are zero

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-rate-card-all-zero`

Usage at these rates contributes zero usage-based cost. Configured request fees can still accrue against a budget, and request and usage limits still apply.

**What to do:** If zero usage-based cost is intentional, keep these rates. Otherwise set the lane's declared class rates in its rate card.

<a id="deprecated-env-var-honored"></a>
### BUSBAR-3021 — A deprecated environment variable is set and still honored — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.5.0
- **Slug:** `deprecated-env-var-honored`

RETIRED. Serving no longer applies deprecated operational environment overrides. Move the provider, worker and upstream HTTP settings they set into config.yaml; old file-overlay selection is read only by the one-time upgrade boot.

**What to do:** Run the 1.6 migration before serving, review and validate its output, then remove the retired variables from launchers. See docs/migration-1.6.md. See BUSBAR-3029.

<a id="config-overlay-rejected"></a>
### BUSBAR-3023 — Config overlay rejected at read (the reason, naming the key and the file) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-overlay-rejected`

RETIRED. Nothing emits this code: an unreadable overlay refuses the boot or reload, and reports as BUSBAR-3017 on the settings read.

**What to do:** Nothing emits this code. See BUSBAR-3017.

<a id="config-metadata-entry-names-no-host"></a>
### BUSBAR-3024 — A metadata host-list entry names no host (it matches nothing and is dropped) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-metadata-entry-names-no-host`

RETIRED. Nothing emits this code: a metadata host-list entry that names no host is refused at startup by config validation, naming the key and the entry.

**What to do:** Nothing emits this code. Fix the entry config validation names.

<a id="config-provider-destination-refused"></a>
### BUSBAR-3025 — A provider URL names a private or loopback host the destination guard refuses *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-provider-destination-refused`

RETIRED. Nothing emits this code. A provider reaches a private or loopback address only when it sets allow_private: true in config.yaml, whoever wrote its base_url (config.yaml or the providers catalog); writing a base_url is not consent, and without the flag the dial is refused (BUSBAR-5051). The grant is never a global hostname permission, and metadata, link-local and OPEN_WEB stay refused.

**What to do:** Nothing emits this code. For a provider on a private or loopback address, set the provider's allow_private: true in config.yaml; arbitrary requests and strict OPEN_WEB checks do not inherit its private reach.

<a id="config-rate-card-missing"></a>
### BUSBAR-3026 — Declared billable classes have no configured rate

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-rate-card-missing`

A plugin declares billable classes for a configured lane, but the plane has no rate card, so usage-based pricing is disabled for it. Startup continues and raw counts remain available. A present rate card is judged instead: a lane it names may leave any declared class unpriced, which is recorded, not billed, and costs nothing, while a configured lane it has no entry for refuses startup (BUSBAR-3118). An explicit zero rate is a configured free class, not a missing rate. Class-parent relationships are reporting and cap projections, not inherited prices.

**What to do:** None required while usage pricing is meant to be off. To bill usage, configure the plane's rate_card, pricing each declared class on each lane (0 explicitly makes it free). Invalid rates, unknown class names and other structural mistakes still prevent startup.

<a id="config-legacy-overlay-not-imported"></a>
### BUSBAR-3027 — A 1.5.5 file overlay held settings this Store had not imported — RETIRED *(retired)*

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-legacy-overlay-not-imported`

RETIRED. Nothing emits this code: serving no longer checks for a 1.5.5 file overlay. The first boot of a 1.5.5 config folds the overlay 1.5.5 read into config.yaml, keeps both originals as `.1.5.5` backups, and a migrated config never reads it again. The number is kept so an old log line still resolves to this page.

**What to do:** Nothing emits this code. Start busbar on the 1.5.5 config.yaml; the boot folds its overlay. See docs/migration-1.6.md.

<a id="config-legacy-overlay-not-read"></a>
### BUSBAR-3028 — A 1.5.5 overlay input was not read — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-legacy-overlay-not-read`

RETIRED. Nothing emits this code: serving no longer looks for 1.5.5 overlay inputs. The first boot of a 1.5.5 config handles them once, in the upgrade, and reports what it did. The number is kept so an old log line still resolves to this page.

**What to do:** Nothing emits this code. See docs/migration-1.6.md.

<a id="retired-env-var-ignored"></a>
### BUSBAR-3029 — A retired launch environment variable is set (converted or ignored)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `retired-env-var-ignored`

busbar 1.6 retired the launch variables BUSBAR_PROVIDERS, BUSBAR_WORKER_THREADS, TOKIO_WORKER_THREADS, BUSBAR_UPSTREAM_HTTP1_ONLY and BUSBAR_UPSTREAM_H2_PRIOR_KNOWLEDGE. None refuses a start: each one set is said once, never echoing its value. BUSBAR_PROVIDERS is read as the providers catalog path, as 1.5.5 read it, unless --providers names one; the two upstream variables are applied over their configuration keys, as 1.5.5 applied them; the two worker variables choose the data-plane worker count around `advanced.worker_threads`, as 1.5.5 ordered them (BUSBAR_WORKER_THREADS wins over the key, TOKIO_WORKER_THREADS stands in for an unset key), and one that is not a positive integer is not read. Emitted pre-tracing, to stderr, at boot and by --validate.

**What to do:** Move the value into config.yaml where a key exists (`providers_file:`, the upstream keys, `advanced.worker_threads`), validate, then remove the variable from the launcher.

<a id="config-operator-inert"></a>
### BUSBAR-3030 — An auth plugin states the operator credential but is not first-party (ignored)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-operator-inert`

An admitted auth plugin states the operator credential, but it is not first-party (not signed by a busbar release key), so it never becomes the operator credential. Nothing in the configuration references it, so it is ignored and the boot continues; each boot also writes an auth.operator.inert audit row naming it.

**What to do:** Remove the plugin from plugins.dir, or narrow plugins.trust so it is not admitted. To make a plugin the operator credential, install the first-party operator credential plugin.

<a id="config-reserved-name"></a>
### BUSBAR-3101 — A registration is named with a reserved word

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-reserved-name`

Inside a section that registers named entries (`<kind>s:`, the root term each plane declares), a few keys belong to Busbar: the section-level `hooks`, `upstream_credentials` and `usage_observations`, and the core-owned settings: the member-set key each plane declares, `routes`, `insecure_transport`, `breaker`, `on_exhausted`, `affinity`, `gates`, `tier`, `work`, `expected_units`, `timeout`, `rate_card` and `fees`. A registration that takes one of those names cannot be told apart from the setting, so the configuration is refused at `--validate` and at startup.

**What to do:** Choose a registration name distinct from the section and plane settings. Then run `busbar --validate`. The reserved names and what each is for are tabled in docs/configuration.md (Reserved names).

<a id="config-model-invalid"></a>
### BUSBAR-3102 — A model definition is invalid — RETIRED *(retired)*

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-model-invalid`

RETIRED. Core no longer emits this code: it does not judge a model's values. The plane that owns the block refuses it (an unknown provider, a `default_max_tokens`, `max_concurrent` or `max_requests` of 0, an `attempt_timeout_ms` of 0 or above the 30-year ceiling, an empty `upstream_model`, or a `context_max` two pools declare differently) and names the model and the field in its own message.

**What to do:** Fix the model field the owning plane's message names, then run `busbar --validate`.

<a id="config-name-reserved-route"></a>
### BUSBAR-3103 — A member, member set or provider is named after a reserved route prefix

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-name-reserved-route`

Members, member sets and providers are reachable at `/<name>/...`. The names `admin` and the native-API root are routed to the operator admin surface before any member, member set or provider route, so an entry with one of those names could never be reached by a client and would bypass its own governance.

**What to do:** Rename the member, member set or provider the message names, and update every reference to it.

<a id="config-name-conflict"></a>
### BUSBAR-3104 — A member set shares its name with a provider or a member

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-name-conflict`

Member sets, providers and members share one route namespace (`/<name>/...`), so a member set may not take the name of a provider or a member: one of the two would be unreachable.

**What to do:** Rename the member set (or the provider or member) so every name is distinct, and update the references to it.

<a id="config-member-set-members-invalid"></a>
### BUSBAR-3105 — A member set's member list is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-member-set-members-invalid`

A member set has no members, a member written as a mapping names no entry (it writes neither `name` nor the plane's own word for one member), a member's `weight` is 0, a member's `attempt_timeout_ms` is 0 or above the 30-year ceiling, or a member names a registration that is not defined (or whose provider is not). A member set with no routable member answers every request with a misleading 503.

**What to do:** Fix the member the message names under `<root term>.<set>.members:`: name a member registered at the plane's declared member path, use a weight of at least 1 and a positive timeout, or remove the set.

<a id="config-member-set-failover-invalid"></a>
### BUSBAR-3106 — A member set's failover block is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-member-set-failover-invalid`

Reserved diagnostic for an invalid member set `failover:` block (`timeout_secs` out of range or unknown `exclusions`). Currently unemitted by `busbar-config`: `failover.max_hops` and `failover.timeout_secs` are clamped to a minimum of `1` at load, and `failover.exclusions` filters listed members without emitting a startup refusal.

**What to do:** Set `failover.timeout_secs` and `failover.max_hops` to positive integers and list only the set's own members under `failover.exclusions`.

<a id="config-member-set-on-exhausted-invalid"></a>
### BUSBAR-3107 — A member set's on_exhausted block is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-member-set-on-exhausted-invalid`

Reserved diagnostic for an invalid member set `on_exhausted` block. Currently unemitted by `busbar-config`: only `fallback_set` (or `fallback_pool`/`fallback`) is read at load; unsupported modes (`least_bad`, `queue`) or unknown fallback targets fall through to `reject` at runtime without emitting this code.

**What to do:** Use `reject` or point `on_exhausted.fallback_set` at a different, defined member set.

<a id="config-member-set-affinity-invalid"></a>
### BUSBAR-3108 — A member set's affinity header name is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-member-set-affinity-invalid`

Reserved diagnostic for an invalid `affinity.header_name`. Currently unemitted by `busbar-config`: header-based affinity (`affinity.mode`, `affinity.header_name`) is not wired into `busbar-config` or `busbar-engine` (sticky selection is driven only by a plane's `W_STICKY` key).

**What to do:** Do not rely on `affinity.header_name` validation or header extraction in this build; remove unused `affinity:` blocks or drive sticky routing via plane `W_STICKY` support.

<a id="config-member-set-fallback-cycle"></a>
### BUSBAR-3109 — Member sets' on_exhausted fallbacks form a cycle

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-member-set-fallback-cycle`

Reserved diagnostic for cyclic `on_exhausted` fallback chains. Currently unemitted by `busbar-config` at startup; cycles are instead broken at runtime by the walk's visited-set loop guard (up to 5 sets per request), which ends the walk with 503.

**What to do:** Ensure `on_exhausted.fallback_set` chains form an acyclic graph so requests do not hit the runtime loop guard and return 503.

<a id="config-member-set-breaker-invalid"></a>
### BUSBAR-3110 — A member set's circuit-breaker settings are invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-member-set-breaker-invalid`

A member set's `breaker:` block has an invalid or out-of-range setting: `base_cooldown_secs` or `max_cooldown_secs` less than `1`, `max_cooldown_secs < base_cooldown_secs`, non-boolean `soft_cooldown`, an unknown `trip.mode` (must be `consecutive` or `error_rate`), `trip.consecutive_n`, `trip.window_secs`, or `trip.min_requests` less than `1`, or `trip.threshold` outside `(0.0, 1.0]`.

**What to do:** Fix the named field under `<section>.<set>.breaker:` (positive integers for counts and cooldowns, `max_cooldown_secs >= base_cooldown_secs`, `threshold` in `(0.0, 1.0]`, and `mode` set to `consecutive` or `error_rate`); see docs/circuit-breaker.md.

<a id="config-member-set-hooks-invalid"></a>
### BUSBAR-3111 — A member set's hook list is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-member-set-hooks-invalid`

A member set's `hooks:` list names a hook that is not defined under top-level `hooks:`, names a tap (only a gate can influence routing), or names a built-in ordering strategy this binary was built without.

**What to do:** Define the hook under top-level `hooks:`, use a gate, or name a strategy this build carries (`busbar --help` lists the build's features).

<a id="config-hook-invalid"></a>
### BUSBAR-3112 — A hook definition is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-hook-invalid`

An entry under top-level `hooks:` (or `global_hooks:`) cannot work as written: it names no plugin, a tap asks to rewrite or to be the default ordering, it takes a reserved name, more than one hook is the default, its timeout is out of range, or its `on_error` chain names an unknown fallback, a tap, an absent ordering strategy or loops.

**What to do:** Fix the hook the message names: set `module:` to a `kind: hook` plugin, use `kind: gate` where it must decide, rename it off reserved words, and end every `on_error` chain on nothing, weighted, reject, first or an ordering strategy.

<a id="config-auth-policy-invalid"></a>
### BUSBAR-3113 — An auth policy or key lifetime setting is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-auth-policy-invalid`

A setting under `auth:` that governs minted keys cannot hold: a duration that does not parse, a per-role mint ceiling wider than the deployment-wide policy, a delegated admin scope that does not parse, or a browser-login method without a `public_url:` to build its redirect URLs.

**What to do:** Fix the named setting: durations are written like `30d` or `12h`, per-role ceilings must stay within `auth.policy`, and a browser login needs top-level `public_url: https://<busbar-host>`.

<a id="config-role-binding-invalid"></a>
### BUSBAR-3114 — A role binding is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-role-binding-invalid`

An entry under `auth.role_bindings` names a module that is in neither auth chain, a role that shadows the reserved operator principal, an unknown admin scope or admin verb, a grant kind no installed plane declares, or a group that does not exist. A binding like that grants nothing, or grants something other than what it says.

**What to do:** Fix the binding the message names; the message prints the exact YAML to add where a module or group is missing.

<a id="config-auth-chain-invalid"></a>
### BUSBAR-3115 — The auth chain cannot authenticate as configured

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-auth-chain-invalid`

The data-plane or admin auth chain is incomplete: it names a module that was removed, it verifies busbar-signed keys without an `auth.signing_key` or without any way to mint one, an operator token sits on a module that is not the operator provider, or the operator token has no answer. Busbar refuses rather than start with an auth surface that admits the wrong callers or none.

**What to do:** Follow the message: generate a signing key with `busbar --generate-signing-key` and reference it from `auth.signing_key`, name `keys` or an IdP plugin in `auth.chain`, and keep the operator token on the operator provider.

<a id="config-plane-open-to-anonymous"></a>
### BUSBAR-3116 — A plane is configured while the data-plane auth chain is empty — RETIRED *(retired)*

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-plane-open-to-anonymous`

RETIRED. Nothing emits this code: auth is plane-agnostic, and no plane has a refusal of its own. An empty `auth.chain` is refused for every plane alike ("auth.chain is empty: no verifier, so nobody could be admitted"); an open deployment names `auth: { chain: [anonymous] }` and is narrowed by `role_bindings.anonymous` on every plane.

**What to do:** Nothing emits this code. To serve callers that present no credential, write `auth: { chain: [anonymous] }` and grant them under `role_bindings.anonymous`; see the auth chapter of docs/configuration.md.

<a id="config-setting-out-of-range"></a>
### BUSBAR-3117 — A global limit or timing setting is out of range

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-setting-out-of-range`

A value under `limits:`, `health:`, `routing:` or `advanced:` is outside what busbar can run with: a timeout or interval of 0 (which fails or disables the thing it bounds), a size below its floor or above its ceiling, a duration above the 30-year ceiling the runtime's clock arithmetic can hold, or reasoning-effort budgets that are zero or not ascending. One case is converted, not refused: `advanced.usage_flush_interval_ms: 0` is raised to 1 ms and logged as a warning carrying this code.

**What to do:** Set the named key within the range the message states, or omit it to take the default; docs/configuration.md lists every default.

<a id="config-rate-card-invalid"></a>
### BUSBAR-3118 — A rate card or fee is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-rate-card-invalid`

A rate card or fee cannot be priced as written: a rate that is negative, not finite or implausibly large, a unit or class the plane does not declare or count, a reserved class priced by name, a rate card entry for a lane that is not defined, a configured lane that a present rate card has no entry for, or a negative per-request fee.

**What to do:** Fix the named entry: price only the units and classes the plane declares, give every configured lane an entry when a rate card is present (a declared class an entry leaves out is recorded and billed nothing; 0 states it free on purpose), keep rates finite and non-negative, and name only defined lanes.

<a id="config-group-invalid"></a>
### BUSBAR-3119 — A group's limits are invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-group-invalid`

A group under `groups:` sets a limit of 0, which rejects every request through the group instead of bounding it.

**What to do:** Use a positive limit, or remove the limit to leave that dimension unbounded.

<a id="config-store-invalid"></a>
### BUSBAR-3120 — A feature needs a store the config does not name, or the store block names no module

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-store-invalid`

Busbar keeps keys minted by the admin API, group budgets and spend, priced usage, the core token issuer's records and the admin configuration overlay in the store named by top-level `store:`. Config is literal: a config with no `store:` block has no store and boots without one, but each feature that keeps such records is refused by name when no store is named, and a `store:` block that is written must name its `module:`.

**What to do:** Add `store: { module: <store plugin> }` (naming a store module and its `settings:`; see that plugin's own documentation), or remove the feature the refusal names. For what 1.5.5 did with no block (state kept in RAM, lost on restart), name the compiled-in `memory` store: the one-time upgrade of a 1.5.5 config.yaml with no block writes exactly that.

<a id="config-secret-reference-invalid"></a>
### BUSBAR-3121 — A secret reference or secret module setting is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-secret-reference-invalid`

A secret is referenced in a way busbar cannot resolve safely: `none` where a credential is required, a reference form the setting does not accept, a shorthand no admitted secret module declares, or module-level settings on a secret module linked into this build that takes none.

**What to do:** Write the canonical `{ module: <secret module>, settings: {...} }` reference, or a shorthand an admitted secret module declares (`busbar --list-plugins` shows them).

<a id="config-metadata-host-entry-invalid"></a>
### BUSBAR-3122 — A metadata host list entry can never match

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-metadata-host-entry-invalid`

`security.blocked_metadata_hosts` is matched by exact IP or hostname. An entry with a CIDR (`/`) or one that maps to no host would silently never match, leaving the protection it was meant to add a no-op.

**What to do:** List exact IPs or hostnames, for example `169.254.169.254`, not `169.254.0.0/16`.

<a id="config-provider-invalid"></a>
### BUSBAR-3123 — A provider definition is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-provider-invalid`

A provider's settings cannot work: a health interval or timeout of 0 or above its ceiling, an `error_map` class that does not exist, a `path` or `path_base` that does not begin with `/`, or an option the provider's protocol does not take.

**What to do:** Fix the field the message names under `providers.<name>:`; docs/providers.md documents every provider field.

<a id="config-provider-destination-blocked"></a>
### BUSBAR-3124 — A provider URL targets a blocked cloud-metadata host

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-provider-destination-blocked`

A provider's `base_url`, `base_url` + `path`, `base_url` + `path_base` or `token_url` resolves to a cloud-metadata (IMDS) endpoint on `security.blocked_metadata_hosts`. Busbar would send credentials there, so it refuses the configuration.

**What to do:** Point the provider at its real API host. No setting admits a cloud-metadata host (BUSBAR-3136), so do not try to allow-list it; if the credential is for a cloud API, use that platform's workload identity.

<a id="config-provider-credential-invalid"></a>
### BUSBAR-3125 — A provider's credential cannot be used as configured

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-provider-credential-invalid`

A provider's outbound credential is invalid for its auth style: the referenced secret does not parse (a service-account key, a signing key), required auth settings are missing, or the settings contradict the style. The message names the provider, the style and the secret's source, never its value.

**What to do:** Fix the secret the message points at (its secret module source) or the provider's auth settings, then run `busbar --validate`.

<a id="config-provider-protocol-unknown"></a>
### BUSBAR-3126 — A provider names a protocol this build does not speak

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-provider-protocol-unknown`

A provider's `protocol:` is not one this binary carries: it is misspelled, or the build has no plane that speaks it.

**What to do:** Use one of the protocols the message lists, or run a build that carries the plane for it.

<a id="config-plane-member-set-invalid"></a>
### BUSBAR-3127 — A plane section's member set is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-plane-member-set-invalid`

A member set in a plane section (at a set path the plane declares) is not one its walk can be built from: under a set key the plane declared, the key holds no map of named sets, a set is no map, writes no `members:` list, has a `member_granted` that is neither true nor false, or a `breaker:` block with a field the breaker does not have; a member's `tier` is neither a word nor an unsigned integer that fits u32; one set name is held by two of the plane's set paths; a set writes a key core does not read and the plane's schema does not state; a set writes `hooks:`, which no section set honours; or a set shares its name with a registration of the section, or a member is another plane's registration or no registration of the section.

**What to do:** Fix the member set the message names: write it under the set path the plane declares as `<name>: { members: [..] }`, name only members registered in the same plane section, give the set its own name, and attach ordering and gating hooks through the section's `hooks:`.

<a id="config-provider-reference-unknown"></a>
### BUSBAR-3128 — A reference names a provider that is not defined or speaks the wrong protocol

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-provider-reference-unknown`

config.yaml (or a plane section) names a provider that providers.yaml and `providers:` do not define, or one whose protocol the referencing plane does not speak.

**What to do:** Define the provider, fix the spelling, or point the reference at a provider of the right protocol; the message lists the valid choices.

<a id="config-section-invalid"></a>
### BUSBAR-3129 — A configuration section is not valid for this build

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-section-invalid`

A top-level section does not parse into its shape, its registry fails its own checks, or it configures a plane whose implementation this binary does not link. The message names the section and the reason.

**What to do:** Fix the section as the message describes, or remove a section this build does not carry.

<a id="config-admin-listener-exposed"></a>
### BUSBAR-3130 — The admin listener is network-exposed without mTLS

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-admin-listener-exposed`

`admin_listen` binds a non-loopback address but `admin_tls.client_ca` is unset, so the admin plane would accept connections from the network without client certificates.

**What to do:** Set `admin_tls.client_ca` to require client certificates, or bind `admin_listen` to a loopback address.

<a id="config-export-invalid"></a>
### BUSBAR-3131 — An export sink definition is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-export-invalid`

An entry under `export:` cannot deliver what it promises: an unknown module, settings the module refuses, a stream or field that does not exist, has no producer or that the module cannot carry, a duplicate, an empty list, a pinned field left out, or `durable: true` that this release does not implement.

**What to do:** Fix the sink the message names; the message lists the valid streams and fields. The `export` section of docs/configuration.md describes the sinks, and docs/export/busbar.content.v2.schema.json is the content schema.

<a id="config-destination-refused"></a>
### BUSBAR-3132 — An outbound destination is refused by the egress policy

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-destination-refused`

A configured outbound URL (an upstream, a token endpoint, a sink) is not one busbar will send to: it is malformed, uses plaintext for a public host, or targets a blocked cloud-metadata host.

**What to do:** Use an `https://` URL for a public host, fix the URL the message names, or point the URL at its real host: no setting admits a cloud-metadata host (BUSBAR-3136).

<a id="config-login-limits-invalid"></a>
### BUSBAR-3133 — A login attempt limit setting is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-login-limits-invalid`

A key of `auth.login_limits`, a provider's `browser_login.max_failures` or `browser_login.failure_window`, `client_address.trusted_proxies` or `client_address.header` is out of range or does not parse, so busbar refuses the config rather than run with a limit nobody chose. Counts are 1..=100 (per account) or at least 1, windows 1m..=24h, `per_account.max_failures` may not exceed `per_source.max_failures`, every trusted proxy is an IP or a CIDR, and the forwarded header is `x-forwarded-for` or `forwarded`.

**What to do:** Fix the key the message names.

<a id="config-destination-names-metadata"></a>
### BUSBAR-3134 — An allowlist entry names a cloud-metadata destination *(retired)*

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-destination-names-metadata`

RETIRED. The global advanced.allow_destinations setting was removed. Private reach is owned by a declared registration or core-selected provider route. No route grant admits cloud metadata.

**What to do:** Remove advanced.allow_destinations. Set allow_private only on the declared registration that requires private reach; metadata stays refused.

<a id="config-private-reach-retired"></a>
### BUSBAR-3135 — A registration still carries the retired per-registration private-address switch *(retired)*

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-private-reach-retired`

RETIRED. Nothing emits this code. A plane registration may set `allow_private`: core reads it as a boolean at the registration its plane declares and grants private reach to that registration's selected route alone, never to another registration, a provider, a request-supplied URL or a callback. A value that is not a boolean, or `allow_private` on a stdio registration, is refused naming the registration. `advanced.allow_destinations` was removed; a configuration that still carries it loads, the key is ignored and one warning line says so.

**What to do:** Nothing emits this code. Set `allow_private: true` only on the registration that must reach a private target; cloud metadata and the gateway's own listeners stay refused whatever is written.

<a id="config-metadata-carve-out-retired"></a>
### BUSBAR-3136 — A retired cloud-metadata carve-out key is set

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-metadata-carve-out-retired`

The configuration sets `security.allow_metadata_hosts`, `security.allow_all_metadata: true` or a provider's `allow_metadata_hosts`. In 1.6.0 cloud metadata is refused for every outbound connection, in every egress class, and no configuration admits it, so these 1.5.5 carve-outs are retired. The configuration is refused rather than read with the carve-out ignored. `security.blocked_metadata_hosts` still extends the denylist.

**What to do:** Remove the keys. A workload that needs cloud credentials uses workload-identity federation (IRSA, AKS workload identity, GKE workload identity federation) through a projected token file, never the instance metadata endpoint.

<a id="config-tls-anchor-invalid"></a>
### BUSBAR-3137 — An outbound.tls trust anchor is not a usable CA

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-tls-anchor-invalid`

A trust anchor listed under `outbound.tls.trust_anchors` or `outbound.tls.destinations[].trust_anchors` was refused at boot: it could not be read, does not parse as PEM, holds no certificate or holds a private key, is not an X.509 v3 CA (`basicConstraints CA:TRUE`, and `keyCertSign` when `keyUsage` is present), is not yet valid (more than five minutes before `notBefore`) or has expired, or rustls does not accept it. busbar refuses to boot rather than open connections with a trust set the operator did not intend. The line names the key, the index, the source (file, env or inline) and the destination it scopes; never the certificate bytes.

**What to do:** List the CA that issued the server's certificate (not the server's own certificate), as a PEM file, environment variable or inline PEM. Rotate an expired CA before restarting. A self-signed server certificate (`CA:FALSE`) is not a trust anchor: issue the server a certificate from a CA you control and list that CA.

<a id="config-tls-anchor-accepted"></a>
### BUSBAR-3138 — An outbound.tls trust anchor was accepted

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `config-tls-anchor-accepted`

Logged once at boot for each operator trust anchor busbar accepted (SHA-256 of the DER certificate, subject, issuer, notAfter, and the scope: `global` or the destination entry), and once for the base set (`roots`: its count and a SHA-256 over the sorted set, and the bundle path for `system`). Each accepted anchor also writes one `config.tls_trust_anchor` audit record.

**What to do:** Nothing to do. Compare the fingerprints with the CAs you intended to trust.

<a id="config-tls-anchor-expiring"></a>
### BUSBAR-3139 — An outbound.tls trust anchor expires within 30 days

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-tls-anchor-expiring`

An operator trust anchor's notAfter is within 30 days. The warning is logged at boot and repeated once a day by the hourly trust-store sweep. When the anchor expires, the sweep withdraws it from new connections (BUSBAR-5048) and the next boot refuses it (BUSBAR-3137).

**What to do:** Rotate the CA: list the new CA beside the old one, restart, then remove the old one once every server presents a chain to the new CA.

<a id="config-tls-trust-empty"></a>
### BUSBAR-3140 — No trust anchor applies to a TLS destination

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-tls-trust-empty`

`outbound.tls.roots: system` found no usable certificate in the operating system's CA bundle (refused at boot), or `outbound.tls.roots: none` is set and a TLS dial matched neither a global trust anchor nor a destination entry listing one (the dial is refused; a pinned destination is refused the same way, never a panic). busbar never opens a TLS connection it cannot verify.

**What to do:** Install the distribution's ca-certificates package or set SSL_CERT_FILE for `roots: system`; with `roots: none`, list the CA under `outbound.tls.trust_anchors` or a matching `outbound.tls.destinations` entry; or use `roots: bundled` (the default).

<a id="config-plaintext-not-admitted"></a>
### BUSBAR-3141 — Plaintext is not admitted to this destination — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-plaintext-not-admitted`

RETIRED. Nothing emits this code: plaintext is no longer admitted by a `plaintext: true` destination entry, and a cleartext dial without the instance's `insecure_transport: { accept: plaintext }` (including loopback) is refused at the dial as BUSBAR-5051 (verdict `plaintext`). A declared endpoint that needs plaintext without that acceptance is refused at load as BUSBAR-3160.

**What to do:** Nothing emits this code. See BUSBAR-5051 and BUSBAR-3160.

<a id="config-plaintext-entry-not-exact"></a>
### BUSBAR-3144 — A plaintext destination entry is not an exact host or IP — RETIRED *(retired)*

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-plaintext-entry-not-exact`

RETIRED. Nothing emits this code: `plaintext: true` on an `outbound.tls.destinations` entry is refused on every entry, an exact host or IP included, naming its replacement: the instance's `insecure_transport: { accept: plaintext, reason: "..." }`.

**What to do:** Nothing emits this code. Remove `plaintext` from the destination entry and set `insecure_transport` on the instance that needs cleartext. See BUSBAR-3163.

<a id="config-wildcard-over-public-suffix"></a>
### BUSBAR-3145 — A destination wildcard is too wide

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-wildcard-over-public-suffix`

An `outbound.tls.destinations` `match` is a wildcard over a single label (for example `*.com` or `*.internal`), which would scope the entry's CAs, pins or identity to names nobody named. Public-suffix-list wildcards (for example `*.co.uk`) are not detected in 1.6.0.

**What to do:** Name the domain you own: `*.corp.example.com`.

<a id="config-tls-base-roots-dropped"></a>
### BUSBAR-3147 — System CA bundle entries were not used

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-tls-base-roots-dropped`

With `outbound.tls.roots: system`, certificates in the operating system's CA bundle that are expired, are not CA certificates, or do not parse are not used as trust anchors. One warning at boot carries the count and the first reason. Operating-system bundles routinely carry such entries, so the boot continues.

**What to do:** Usually nothing. If a CA you rely on is in the count, update the base image's ca-certificates package or list the CA under `outbound.tls.trust_anchors`.

<a id="config-tls-destination-invalid"></a>
### BUSBAR-3148 — An outbound.tls destination entry is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-tls-destination-invalid`

An `outbound.tls.destinations` entry was refused at boot: its `match` is not a host, `*.domain`, IP or CIDR; a `pin_spki_sha256` is not `sha256/<base64>` of 32 bytes; its `client_identity` certificate or key cannot be read or do not belong together. The line names the index and the key, never key material.

**What to do:** Correct the entry. Client identity keys are read by core from a file or environment variable and are never handed to a plugin.

<a id="config-proxy-delegates-address-check"></a>
### BUSBAR-3149 — Outbound connections go through a proxy

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `config-proxy-delegates-address-check`

HTTP(S)_PROXY / ALL_PROXY is set. busbar judges every target's name, and when the name resolves locally it judges every address it answers and refuses a private or metadata answer even behind the proxy. A name that does not resolve locally is reached through the proxy's own resolution, so the address check is delegated to the proxy for it. One line at boot (proxy endpoint redacted, NO_PROXY) and one audit record. Trust anchors are selected by the target, never by the proxy hop.

**What to do:** Nothing, if the proxy is yours. Make sure the proxy enforces your egress policy for names it resolves.

<a id="config-plaintext-endpoint-refused"></a>
### BUSBAR-3160 — A plugin instance would connect without TLS

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-plaintext-endpoint-refused`

At `check`, a plugin instance declared an endpoint busbar would dial without TLS (a TCP, `http://` or unix-socket destination with no TLS) and the instance has no `insecure_transport` acceptance for it. Verified TLS is the default. Plaintext requires the instance's explicit acceptance even for loopback and unix sockets; `accept: unverified_tls` alone does not admit plaintext. The configuration is refused before any connection is opened.

**What to do:** Turn on TLS for the connection and make the server's certificate verifiable (a CA under `outbound.tls.trust_anchors`, or a pin under `outbound.tls.destinations`); or, if verified TLS is not possible, add `insecure_transport: { accept: plaintext, reason: "<why this is acceptable>" }` to the instance's block.

<a id="config-insecure-transport-accepted"></a>
### BUSBAR-3162 — A plugin instance runs with insecure_transport accepted

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-insecure-transport-accepted`

An instance's `insecure_transport` acceptance admits plaintext, unverified TLS or both to the destinations the line names. Anything sent to them, credentials included, can be read and altered by anyone who can intercept the network path. The acceptance is recorded as a `config.insecure_transport_accepted` audit row.

**What to do:** Remove the instance's `insecure_transport` once the server offers verifiable TLS.

<a id="config-insecure-transport-invalid"></a>
### BUSBAR-3163 — An insecure_transport acceptance is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-insecure-transport-invalid`

An `insecure_transport` block was refused at load: it is not a map, its `accept` list is empty, repeated or names an unknown value (the values are `plaintext` and `unverified_tls`), it names a key other than `accept` and `reason`, its `reason` is missing or unusable, or none of the instance's declared endpoints needs the acceptance. The line names the path and the key.

**What to do:** Fix or delete the block. `accept` takes `plaintext`, `unverified_tls` or both, once each, with a `reason`; an acceptance an instance does not need is refused, so remove it.

<a id="config-private-reach-unnamed"></a>
### BUSBAR-3164 — A plugin instance asks to reach a private host its settings do not name

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-private-reach-unnamed`

At `check`, a plugin instance declared an endpoint in a private-reach egress class (operator infrastructure, or loopback allowed), and no value the operator wrote at one of the module's declared `fetch` endpoint settings names that host and port, or such a setting names a host without a port. Only those settings count: a value anywhere else in the instance's settings, a `browser-redirect` setting, a default the plugin fills in and a value a dropped-in secret plugin produces grant nothing. The configuration is refused before any connection is opened; the line names the instance, its module and (for a missing port) the setting, never the host. Each refusal writes one `plugin.private_reach_refused` audit row per instance per minute. `busbar --validate` prints, per instance, which setting grants private reach to which host.

**What to do:** Write the host the instance must reach, with its port, in the endpoint setting the module documents for it: state the port, as `host:port` or as a URL with its port (only an http, https, ws or wss URL may leave its default port). If you did not expect this instance to reach a private address, do not run it: the module asked for a destination you did not give it.

<a id="config-private-reach-granted"></a>
### BUSBAR-3165 — A plugin instance runs with private_reach

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-private-reach-granted`

An instance's `private_reach` lets its dials to the origins the line names reach a private or loopback address. Cloud-metadata addresses, obfuscated address encodings and every other origin stay refused, and each dial's resolved addresses are judged again, so a name that later resolves to a metadata address is still refused. The grant is recorded as a `config.private_reach_granted` audit row at every boot and kept reload, and each lifted dial is counted in `busbar_egress_private_reach_total`.

**What to do:** Remove the instance's `private_reach` once it no longer needs to reach a private host.

<a id="config-private-reach-invalid"></a>
### BUSBAR-3166 — A private_reach entry is invalid

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-private-reach-invalid`

A `private_reach` list was refused: it is not a list of text, an entry is neither an exact origin `https://host[:port]`, a database or directory origin `tcp://host:port`, nor the loopback any-port form (`http(s)://localhost:*`, `http(s)://127.0.0.1:*`, `http(s)://[::1]:*`) (a path, a trailing `/`, a query, userinfo, any other wildcard, a CIDR or an IP range is refused), an `http://` entry names a host that is not loopback, an origin is repeated, or (at the instance's `check`) an entry is not the origin of a FETCH or OPEN endpoint the instance declares. The line names the path, or the instance, its module and the entry.

**What to do:** Write each entry as the exact origin the instance declares, `https://host:port` (or `tcp://host:port` for a database or directory connection), once; use `http://` only for a loopback host, beside an `insecure_transport` acceptance, and the any-port form only for loopback. Remove an entry the instance does not declare.

<a id="config-grammar-changed"></a>
### BUSBAR-3170 — A configuration word, section or style changed its owner after it was read

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-grammar-changed`

The configuration was read under the grammar its admitted modules declared at that moment. A secret shorthand word, a core grammar role, a plane section or an outbound auth style the configuration uses is declared differently by what admission now gives (plugins.dir changed after the read), or by the Store's plugin version pins at boot, or would be at the next start after a pin. Busbar refuses rather than read a value under one declaration and resolve it under another: a reload or apply is refused and the running generation keeps serving, a boot exits, and a pin is not written. The message names the item and both owners with their files. A module upgraded with an equal declaration never refuses, and an item the configuration does not use never refuses.

**What to do:** Reload (or restart) to read the configuration again. At boot, make config.yaml's plugins: block admit the same module, write the canonical `{ module: ..., settings: ... }` reference, or start once with --config-only and remove the pin with POST /api/v1/admin/plugins/rollback.

<a id="config-reserved-key"></a>
### BUSBAR-3171 — A reserved configuration key was written

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-reserved-key`

A key busbar reserves or has retired was written in config.yaml or in an admin configuration publication. It is refused by name before the document is read, rather than with the generic unknown-field error, so the reason and the remedy are stated. Another unknown key keeps the generic error.

**What to do:** Remove the key the message names. For `plugins.trust.operator`: 1.6.0 operator plugins must be first-party signed, so there is no operator trust setting to write.

<a id="config-plaintext-listener"></a>
### BUSBAR-3172 — A listener would serve plaintext without an acceptance

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-plaintext-listener`

The data listener (`listen`) or the admin listener (`admin_listen`) is not bound only to loopback and has no TLS (`tls:` / `admin_tls:`) and no explicit acceptance to serve in the clear, or an acceptance is written beside TLS. Anything sent to such a listener, credentials included, can be read and altered on the network path. A listener bound only to a loopback address (127.0.0.0/8, `[::1]`) serves this host alone: it needs no acceptance and the boot warns once that it serves in the clear. A host name (`localhost` included), `0.0.0.0`, `[::]` and every other address is judged as not loopback. The upgrade from 1.5.5 writes the acceptance, with a reason saying so, for each listener 1.5.5 served to the network without TLS, and reports it under this code. A Store overlay cannot set an acceptance; an overlay that sets TLS makes a file acceptance inert, and the boot warns that it can be removed.

**What to do:** Add `tls:` (or `admin_tls:`) with a certificate and key, bind the listener to a loopback address, or, to serve it to the network in the clear deliberately, write `listen_insecure_transport: { accept: [plaintext], reason: "..." }` (or `admin_listen_insecure_transport:`) with your real reason in config.yaml. A listener that has TLS takes no acceptance. An acceptance the upgrade wrote keeps 1.5.5's behaviour: replace it with TLS.

<a id="config-hook-fails-open-default-deadline"></a>
### BUSBAR-3173 — A gate hook fails open under the default 1 ms deadline

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-hook-fails-open-default-deadline`

A gate hook names no `on_error`, its prompt grant is not `rw`, and its `timeout_ms` is the 1 ms default (left out, or written as 1). It therefore runs under the defaults: a failure or a missed deadline lets the request through (`on_error: nothing`), and the deadline is 1 ms. A hook that does real work, or a host under load, misses a 1 ms deadline, so a slow security gate silently drops out and requests pass unchecked. The configuration is admitted and the defaults are unchanged; this is a warning, once per hook at boot and under `--validate`.

**What to do:** On every gate that must not be skipped, set `on_error: reject` and a `timeout_ms` the hook can meet under load. Set `on_error: nothing` explicitly where letting the request through is the intent; the warning then stops.

<a id="config-media-route-hooked"></a>
### BUSBAR-3174 — A route that takes media sessions has hooks bound to it

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-media-route-hooked`

A plane route has a media listen address (`<plane>.routes.<id>.media.listen`), so it can accept media sessions, and hooks reach that plane instance's walks: a global hook, the plane's section `hooks`, or a member set it walks that names gates or an ordering strategy or inherits the `default: true` hook. A media session answers its caller first and walks to its member after that answer, and there is no stage at which a walk after the answer can be shown to hooks, so such a session could never be walked. The configuration is refused at load and by `--validate` rather than ending every such session when it is placed.

**What to do:** Serve media sessions on a plane instance no hook reaches: remove the route's `media.listen`, or remove the hooks that reach that plane instance (its section `hooks`, the global hooks, and the gates and ordering strategy of the member sets it walks).

<a id="config-path-claim-overlap"></a>
### BUSBAR-3175 — Two route claims overlap on one path

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-path-claim-overlap`

Every plugin route (an export instance's scope or route, a hook's route) is judged when the configuration is assembled, before any listener mounts it. Two declarations overlap when they name one method on one path, the path compared with parameter names dropped (`{id}` and `{name}` are one parameter) and letter case ignored. The plugin route table is one table that both listeners read, so an operator route and a data route on one path and method overlap too. Two owners of one route would leave one of them silently unserved or make the mount fail, so the configuration is refused and nothing is mounted.

**What to do:** Keep one of the two instances the message names, or move one of the routes to another path. A hook's routes sit under `/hooks/<instance>/` and an export's under `/exports/<instance>/`; only the scrape sink claims a free path such as `/metrics`.

<a id="config-path-unclaimable"></a>
### BUSBAR-3176 — A plugin route is declared at a path it may not claim

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-path-unclaimable`

Every plugin route's path is judged when the configuration is assembled, before any listener mounts it. It is refused when it is not a canonical path (it starts with `/`; it has no empty, `.` or `..` segment and no trailing `/`; it holds no percent-encoding, backslash, `?`, `#`, space or control character; a parameter is a whole `{name}` segment and a catch-all a whole `{*name}` segment, the last one), when it is one of core's own paths (the admin API surface, the health probes, `/stats`, the token and connect paths, the delegated-credential surface and every path the installed issuer mounts, compared without letter case), or when it lies outside the prefix its instance owns alone. A hook owns `/hooks/<instance>/` and an export `/exports/<instance>/`; a parameter or catch-all may sit only there, so no route can shadow core or another instance. The scrape sink alone may also claim a literal path outside `/hooks` and `/exports`.

**What to do:** Declare the route under the instance's own prefix, or at a literal path core does not serve. A plugin you did not write is refused as installed: report the message to its publisher.

<a id="config-browser-login-no-authorize-origin"></a>
### BUSBAR-3177 — Hosted login unserved: a redirect provider names no authorization endpoint

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `config-browser-login-no-authorize-origin`

A redirect sign-in sends the browser only to the origin of the authorization endpoint the provider's own settings configure: an absolute `https` URL (`http` only on a loopback host: 127.0.0.0/8, `::1`, `localhost`) with no user info in `authorize_base`, `authorization_endpoint` or `authorize_url` under `identity-providers.<name>.settings`. None of them names such a URL, so that provider's hosted login has no origin it may send a browser to: it is left unserved (its button is not shown, no sign-in through it is started, and a sign-in begun on it answers 404 naming this code) while the generation boots, or reloads, and serves every other login. A provider that leaves its authorization endpoint to its plugin's default names none, and neither does one that names only its `issuer`: an issuer is not an authorization endpoint. This is a warning, once per such provider at boot and on each reload or apply, and under `--validate`; it names `identity-providers.<name>.browser_login`.

**What to do:** Set the provider's authorization endpoint explicitly in its settings, in the setting its plugin documents for it: even where it equals the plugin's default, and even where the issuer's discovery document names it (an issuer is not an authorization endpoint).

<a id="config-browser-login-plugin"></a>
### BUSBAR-3178 — Hosted login refused: the provider's plugin cannot serve it

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-browser-login-plugin`

A provider has a `browser_login` block, but this generation opened no auth instance for it, its `kind: auth` image declares no login (M_LOGIN with FB_LOGIN_REDIRECT or FB_LOGIN_CREDENTIAL), its login facts are invalid, or the method is already bound to another auth instance. The generation is refused at bind, so no sign-in button is shown that cannot be completed. Boot is refused; a reload or apply keeps the generation already serving. The message names `identity-providers.<name>.browser_login` and the cause.

**What to do:** Use a `kind: auth` plugin that offers hosted login for the provider, or remove its `browser_login` block to use the provider as a verifier only.

<a id="config-browser-login-public-url"></a>
### BUSBAR-3179 — Hosted login refused: public_url cannot carry its redirect

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-browser-login-public-url`

A provider has a `browser_login` block, so the identity provider sends each signing-in browser back to `<public_url>/auth/token` with the sign-in's code. Top-level `public_url` is unset, is not an absolute URL, carries user info, or is not `https` (`http` is accepted only for a loopback host: 127.0.0.0/8, `::1` or `localhost`), so the code could cross the network in the clear. Boot is refused; a reload or apply keeps the generation already serving. The message names `identity-providers.<name>.browser_login` and never echoes the URL.

**What to do:** Set top-level `public_url` to the absolute `https` URL your users reach Busbar at, with no user info (`http` only for a loopback host), or remove the provider's `browser_login` block.

<a id="config-store-not-atomic"></a>
### BUSBAR-3180 — A store does not declare that one commit applies whole or not at all

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-store-not-atomic`

The configured store image's describe facts do not carry `FB_ATOMIC_COMMIT`, the store interface's declaration that one commit applies its slot row, every fence and condition and every write together or none of them, on any error, timeout, cancellation or lost connection, and a candidate it does not apply leaves none of its writes behind. Busbar keeps spend, budgets and its journal in the store, and a commit that could land in part could count a charge twice or lose it, so such a store is refused by its own declaration at `--validate` and at boot, before any read or write. The message names the instance and the module.

**What to do:** Install a release of the store plugin built for this busbar that declares `FB_ATOMIC_COMMIT`, or select another store with `store.module`.

<a id="config-auth-carrier-proof-field"></a>
### BUSBAR-3181 — A credential carrier is named as the proof-of-possession field

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-auth-carrier-proof-field`

A data chain would read a credential from the head field that carries a proof of possession (RFC 9449): the `keys` entry's `settings.carriers` names it, or a chain member declares it as a credential header (declared as the member's proof carrier it is legal). A proof is not a credential, and a proof field read as a credential could never be judged, so every request carrying one would be refused. The configuration is refused where it is applied rather than refusing those requests one by one.

**What to do:** Remove the proof field from the `keys` entry's `settings.carriers`, or use a chain member that reads its credential from another header.

<a id="config-browser-login-signing-key"></a>
### BUSBAR-3182 — Hosted login refused: auth.signing_key is unset

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-browser-login-signing-key`

A provider has a `browser_login` block, but `auth.signing_key` is unset or declared keyless. Hosted login keys its login cookie, the sealed plugin state and the attempt limiter from the signing key: without it every node would key them on its own, so a callback that lands on another node fails, and no self-serve key could be issued. The configuration is refused when it is built. The message names `identity-providers.<name>.browser_login`.

**What to do:** Set `auth.signing_key` to the same secret on every node, or remove the provider's `browser_login` block.

<a id="config-caller-fallback-crosses-source"></a>
### BUSBAR-3184 — A member set's fallback crosses the credential source

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-caller-fallback-crosses-source`

A member set whose members are `upstream_credentials: passthrough` falls back (`on_exhausted`, followed through every further fallback) to a member set that is not a passthrough set of the same provider read on the same carrier, or a member set of another credential source falls back into a passthrough set. A caller's key is never sent to another provider, a caller is never served on Busbar's own key when its own fails or is absent, and a lane's walk never spills into a set that sends the caller's key. It is refused at startup, on `--validate` and on every configuration apply. The message names both member sets.

**What to do:** Fall back from a passthrough member set only to a passthrough member set of the same provider, and from any other member set only to a set that is not passthrough; or set `on_exhausted` to reject.

<a id="config-auth-instance-name-shared"></a>
### BUSBAR-3185 — Two outbound auth instances would carry one name

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-auth-instance-name-shared`

Core names the outbound auth instance it opens for a provider after the provider (`<provider>-outbound`, `<provider>-<protocol>-outbound`, `<provider>-<protocol>-caller-outbound` for a passthrough member's keyless one), and two of those names, or one of them and an authored `identity-providers:` instance, came out the same. Which instance a member is bound to must never depend on which of two same-named instances was opened last, so the configuration is refused at startup, on `--validate` and on every configuration apply. The message names the shared instance name.

**What to do:** Rename one of the providers whose names run together (for example a provider named after another provider and its protocol), or the authored instance.

<a id="plane-declares-reserved-credential-word"></a>
### BUSBAR-3186 — A plane image declares a credential word core reserves

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `plane-declares-reserved-credential-word`

A plane image's description declares, as a head field a caller may present its own upstream key on, a field core never lends upstream: one that frames or routes the upstream request (`host`, `content-length`, `transfer-encoding`, `connection`, `te`, `upgrade`, `trailer`, `keep-alive`), a forwarding field (`forwarded`, any `x-forwarded-*`), any `proxy-*` field, or one that carries a credential to Busbar (`cookie`, a credential field an auth image or the build states, the proof-of-possession field); or it declares `caller_credential`, the grant kind core keeps for `allow_caller_credential`, as a scope kind (a route's walk kind, a checked kind or a resource kind a route selects). Lending a framing or forwarding field would let a declaration smuggle a request; the others would let plugin-written state widen what a caller's credential reaches. The image is refused when its description is read, at startup, on `--validate` and on every configuration apply. The message names the image and the word.

**What to do:** Install a plane image that does not declare the reserved word; report the image to its publisher.

<a id="caller-key-refused"></a>
### BUSBAR-3187 — The key a caller brought on its passthrough carrier was refused — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `caller-key-refused`

RETIRED. Nothing emits this code: the refusal of the key a caller brought on its passthrough carrier is a runtime authentication refusal, reported as BUSBAR-4073. The number is kept so a log line from a pre-release build still resolves to this page; it is never reused.

**What to do:** Nothing emits this code. See BUSBAR-4073.

<a id="key-caller-grant-unknown"></a>
### BUSBAR-3188 — A key's caller-credential grant names no passthrough member set

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `key-caller-grant-unknown`

A `POST /keys` or `PATCH /keys/{id}` body's `allow_caller_credential` names a member set that is not a member set of the running configuration whose members are `upstream_credentials: passthrough`. The grant would admit nothing, so the request is refused with 400 and the key is not written. The message names the set. A set removed from the configuration later leaves the key's grant of it granting nothing.

**What to do:** Name a member set of the running configuration whose members are `upstream_credentials: passthrough`, or `*` for every such set. A key that must reach no such set states `allow_caller_credential: []` or leaves it out.

<a id="caller-key-absent"></a>
### BUSBAR-3190 — A caller brought no upstream key on its passthrough carrier — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `caller-key-absent`

RETIRED. Nothing emits this code: a caller that brings no upstream key on its passthrough carrier is refused at run time as an authentication refusal, reported as BUSBAR-4074. The number is kept so a log line from a pre-release build still resolves to this page; it is never reused.

**What to do:** Nothing emits this code. See BUSBAR-4074.

<a id="migrate-path-missing"></a>
### BUSBAR-3401 — The retired migration command was given no file to migrate — RETIRED *(retired)*

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `migrate-path-missing`

RETIRED. Nothing emits this code: the retired migration command is gone in 1.6.0; the first boot of a 1.5.5 config migrates it in place and keeps a `config.yaml.1.5.5` backup beside it. The number is kept so an old log line still resolves to this page.

**What to do:** Nothing emits this code. Start busbar on the 1.5.5 config.yaml; the boot migrates it. See docs/migration-1.6.md.

<a id="migrate-source-unreadable"></a>
### BUSBAR-3402 — The retired migration command could not read the file it was given — RETIRED *(retired)*

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `migrate-source-unreadable`

RETIRED. Nothing emits this code: the retired migration command is gone in 1.6.0; the first boot of a 1.5.5 config migrates it in place and keeps a `config.yaml.1.5.5` backup beside it. The number is kept so an old log line still resolves to this page.

**What to do:** Nothing emits this code. Start busbar on the 1.5.5 config.yaml; the boot migrates it. See docs/migration-1.6.md.

<a id="migrate-launch-directory"></a>
### BUSBAR-3403 — The retired migration command could not resolve its working directory — RETIRED *(retired)*

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `migrate-launch-directory`

RETIRED. Nothing emits this code: the retired migration command is gone in 1.6.0; the first boot of a 1.5.5 config migrates it in place and keeps a `config.yaml.1.5.5` backup beside it. The number is kept so an old log line still resolves to this page.

**What to do:** Nothing emits this code. Start busbar on the 1.5.5 config.yaml; the boot migrates it. See docs/migration-1.6.md.

<a id="migrate-failed"></a>
### BUSBAR-3404 — The retired migration command refused the file — RETIRED *(retired)*

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `migrate-failed`

RETIRED. Nothing emits this code: the retired migration command is gone in 1.6.0; the first boot of a 1.5.5 config migrates it in place and keeps a `config.yaml.1.5.5` backup beside it. The number is kept so an old log line still resolves to this page.

**What to do:** Nothing emits this code. Start busbar on the 1.5.5 config.yaml; the boot migrates it. See docs/migration-1.6.md.

<a id="migrate-refresh-ttl-meaning-changed"></a>
### BUSBAR-3405 — Migration carried refresh_ttl over to verify_ttl, whose meaning differs — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `migrate-refresh-ttl-meaning-changed`

RETIRED. Nothing emits this code: the 1.6 migration in core does not rewrite a plane registration's `refresh_ttl` into `verify_ttl`. Those settings belong to the plane that owns the registration, which reports its own settings under its own `BUSBAR-<plugin>-NNNN` codes.

**What to do:** Nothing emits this code. Set the owning plane's settings as its own documentation describes.

<a id="migrate-admin-scope-widened"></a>
### BUSBAR-3406 — Migration widened a retired delegated admin scope to full — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `migrate-admin-scope-widened`

RETIRED. Nothing emits this code: the 1.6 migration does not widen a retired delegated admin scope to `full`. A `max_admin_scope` other than `read-only` or `full` is refused by the config parse, naming the identity source, so nothing is silently broadened.

**What to do:** Nothing emits this code. Write `read-only` or `full` (or omit the key for the default) where the refusal names it.

<a id="migrate-empty-grant-list-flipped"></a>
### BUSBAR-3407 — An empty grant list on a role binding changed meaning — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `migrate-empty-grant-list-flipped`

RETIRED. Nothing emits this code. Key access is deny by default: a key or role binding reaches only the kinds it is granted, and an empty or absent grant list grants nothing. The migration keeps each 1.5.5 grant list as written and writes `["*"]` where 1.5.5 had no list, so no binding changes reach.

**What to do:** Nothing emits this code. See docs/migration-1.6.md.

<a id="migrate-ungoverned-binding-added"></a>
### BUSBAR-3408 — Migration added a binding that keeps 1.5.5's ungoverned access

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `migrate-ungoverned-binding-added`

1.5.5 admitted a principal its identity provider recognised even when no role binding granted it anything; 1.6.0 refuses such a principal (403 `insufficient_scope`). To keep a migrated deployment serving the same callers, the migration wrote a binding for them, `"*": { allowed_<root term>: ["*"] }`: every member set, no group, no budget.

**What to do:** Tighten the named binding (allowed_<root term>, a group with limits) or remove it to refuse those principals.

<a id="migrate-worker-threads-ignored"></a>
### BUSBAR-3409 — BUSBAR_WORKER_THREADS was not a positive integer and was not captured — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `migrate-worker-threads-ignored`

RETIRED. Nothing emits this code: the migration captures nothing from BUSBAR_WORKER_THREADS. It carries `advanced.worker_threads` unchanged, except a 0, which it removes and reports. A launcher that still sets the variable gets one BUSBAR-3029 line at start.

**What to do:** Remove BUSBAR_WORKER_THREADS from the launcher when convenient.

<a id="migrate-private-reach-to-allowlist"></a>
### BUSBAR-3410 — A registration's allow_private was replaced by exact advanced.allow_destinations entries *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `migrate-private-reach-to-allowlist`

RETIRED. Nothing emits this code. A registration's `allow_private` is kept: it is core's own boolean at the declared registration and grants private reach to that registration's selected route alone. `advanced.allow_destinations` was removed, and the migration writes no entries to it.

**What to do:** Nothing to do. Keep `allow_private: true` only on a registration that must reach a private target; cloud metadata stays refused whatever is written.

<a id="migrate-metadata-carve-out-removed"></a>
### BUSBAR-3411 — A retired cloud-metadata carve-out key was removed

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `migrate-metadata-carve-out-removed`

The migration removed `security.allow_metadata_hosts`, `security.allow_all_metadata` or a provider's `allow_metadata_hosts`, naming each removed entry. 1.6.0 refuses cloud metadata for every outbound connection and no configuration admits it; a destination the carve-out reached is now refused.

**What to do:** If a removed entry reached an instance credential endpoint, move that workload to workload-identity federation (IRSA, AKS workload identity, GKE workload identity federation) through a projected token file.

<a id="protocol-word-shared-by-two-planes"></a>
### BUSBAR-3412 — A protocol word is declared by two loaded planes

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `protocol-word-shared-by-two-planes`

Two admitted planes declare the same upstream protocol word (the protocol a `providers:` entry speaks), so the entry could not be given to one of them. The message names the word and both planes. It is refused at startup, on `--validate` and on a configuration reload, even when no entry or registration uses the word.

**What to do:** Load only one of the two planes, or install a plane image that does not declare the word, then restart.

<a id="config-caller-carrier-undeclared"></a>
### BUSBAR-3413 — A passthrough member's protocol declares no carrier for the caller's own key

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-caller-carrier-undeclared`

A member is configured `upstream_credentials: passthrough` (the caller brings its own upstream key), but the plane serving it declares no head field on which a caller may present that key for the member's protocol. Core reads a caller's key only on a carrier the protocol declares, so the member could never be given one. It is refused at startup, on `--validate` and on every configuration apply. The message names the member and the protocol.

**What to do:** Use `upstream_credentials: own` (Busbar's configured key) or `connection` for the member, or install a plane that declares a caller carrier for the protocol.

<a id="config-caller-carrier-consumed"></a>
### BUSBAR-3414 — A passthrough member's caller carriers are all read by the auth chain

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-caller-carrier-consumed`

A member is configured `upstream_credentials: passthrough`, but every head field its protocol declares for the caller's own upstream key is also a field the data auth chain reads a credential from (an identity provider's or the `keys` verifier's carrier), or core holds no carriers for a chain position. A credential the gate consumed is never sent upstream, so no carrier is left for the caller's key. It is refused at startup, on `--validate` and on every configuration apply. The message names the protocol's carriers and the chain's.

**What to do:** Have callers authenticate to Busbar on a field the protocol does not declare (for example configure the `keys` verifier's `carriers`), so a declared field stays free for the provider key; or use `upstream_credentials: own`.

<a id="config-caller-member-set-mixed"></a>
### BUSBAR-3415 — A member set mixes passthrough members with other providers or sources

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-caller-member-set-mixed`

A member set holds `upstream_credentials: passthrough` members of more than one provider, or passthrough members beside members that use Busbar's own key or a caller connection. A caller's key is never sent to a second provider and never replaced by the lane's key on failover, so such a set is refused at startup, on `--validate` and on every configuration apply. The message names the set and the providers.

**What to do:** Give each provider's passthrough members a member set of their own, with no member of another credential source.

<a id="config-caller-grant-unknown"></a>
### BUSBAR-3416 — A caller-credential grant names no passthrough member set

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `config-caller-grant-unknown`

A role binding's `allow_caller_credential` names a member set none of whose members is `upstream_credentials: passthrough`. The grant would admit nothing, so it is refused rather than left inert. It is refused at startup, on `--validate` and on every configuration apply. The message names the set.

**What to do:** Name a member set whose members are `upstream_credentials: passthrough`, or `*` for every such set.

## 4xxx — Auth & identity

<a id="token-exchange-mint-failed"></a>
### BUSBAR-4001 — Token-exchange could not mint a self-serve key

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `token-exchange-mint-failed`

An authenticated, authorized token-exchange request could not be completed because minting the self-serve key failed inside busbar (a keystore write or HMAC/signing fault), so the caller receives a 500. The identity was valid; the failure is on busbar's side, not the client's.

**What to do:** Investigate the keystore / signing subsystem — check disk, permissions, and the key-derivation secret. The condition is rare; capture the logged detail and file a bug if it recurs.

<a id="login-offload-saturated"></a>
### BUSBAR-4002 — Login plugin offload saturated (permit not acquired; login rejected fail-closed)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `login-offload-saturated`

A login-plugin call could not obtain a blocking-offload permit within the wait window because the offload budget is fully in flight — a login plugin is wedged and not returning. busbar rejects the login fail-closed rather than complete a login it never ran. Warned once on entry to the saturated state; recurrence logs at debug.

**What to do:** Investigate the login plugin (its directory bind or identity-provider round-trip) — it is blocking past its timeout. Restore or restart it; the saturation clears once calls return within budget.

<a id="login-plugin-panicked"></a>
### BUSBAR-4003 — Login plugin call panicked (login rejected fail-closed)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `login-plugin-panicked`

A login plugin's blocking call panicked (the offloaded task returned a join error), so busbar rejects the login fail-closed rather than complete a login it never verified. A panicking plugin is a plugin bug.

**What to do:** Fix the login plugin — a panic on the login path is a bug in that plugin. Capture the logged method/op context and the plugin's own logs; logins via that method fail until it is corrected.

<a id="auth-chain-open-relay"></a>
### BUSBAR-4004 — auth.chain is empty (open relay)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `auth-chain-open-relay`

The auth chain was built with no verifiers and no keys-in-chain, so every data-plane request is admitted unauthenticated — an OPEN RELAY. This is acceptable only for local development. Emitted once when the chain is built.

**What to do:** Configure `auth.chain` (a `keys` verifier and/or an auth plugin) before exposing busbar to any untrusted network. An open relay in production forwards anyone's traffic on your upstream credentials.

<a id="auth-offload-saturated"></a>
### BUSBAR-4005 — Auth chain offload saturated (permit not acquired; request denied fail-closed) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `auth-offload-saturated`

RETIRED. Nothing emits this code: it came from the kernel router auth chain, which waited for a blocking-offload permit before running the chain. That chain is deleted; the native data chain runs on the async path with no offload permit, so this state cannot occur. A login plugin that is not returning still reports as BUSBAR-4002.

**What to do:** Nothing emits this code. See BUSBAR-4002.

<a id="auth-chain-panicked"></a>
### BUSBAR-4006 — Auth chain panicked (request denied fail-closed) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `auth-chain-panicked`

RETIRED. Nothing emits this code: it came from the join of the kernel router auth chain's blocking task, which is deleted. The native data chain runs on the async path with no such task to join. A panicking login plugin still reports as BUSBAR-4003.

**What to do:** Nothing emits this code. See BUSBAR-4003.

<a id="admin-module-unresolved"></a>
### BUSBAR-4007 — admin_auth names a module with no resolved plugin

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-module-unresolved`

The admin auth chain named a module that has no resolved plugin, and busbar skipped it fail-closed. This is supposed to be impossible after a successful boot — `AdminAuthChain::build` fails closed on any unresolvable name — so reaching it means the admin-module table drifted from the configured chain.

**What to do:** Investigate the admin auth configuration and plugin load state; a named admin module is missing at runtime. Restart busbar so boot re-resolves the chain, and file a bug with the logged module name if it persists.

<a id="admin-offload-saturated"></a>
### BUSBAR-4008 — Admin auth offload saturated (permit not acquired; request denied fail-closed)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-offload-saturated`

The admin auth chain could not obtain a blocking-offload permit within the wait window because the admin offload budget is fully in flight — an admin auth plugin is wedged and not returning. The chain never ran, so busbar denies fail-closed. Warned once on entry to the saturated state; recurrence logs at debug.

**What to do:** Investigate the admin auth plugin — it is blocking past its timeout. Restore or restart it; admin access is denied until admin-chain calls return within budget.

<a id="admin-chain-stalled"></a>
### BUSBAR-4009 — Admin auth chain did not complete in time (request denied fail-closed)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-chain-stalled`

The admin auth chain's offloaded task did not complete within its deadline, or it panicked, so busbar denies the admin request fail-closed rather than admit an unverified operator. Warned once on entry to the stalled state; recurrence logs at debug.

**What to do:** Investigate the admin auth plugin — it is slow or crashing on the admin path. Restore or restart it; admin access is denied until the chain completes within its deadline.

<a id="admin-forbidden-suppressed"></a>
### BUSBAR-4010 — Admin request forbidden (audit record suppressed this window)

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `admin-forbidden-suppressed`

An admin request was forbidden (insufficient scope for the path), and a durable audit record for it was suppressed because one was already written for this principal in the current rate window. This is a per-request signal of a CLIENT-side authorization failure, not an operator problem, so it is emitted at debug to avoid log spam under a client that keeps retrying a forbidden call.

**What to do:** None — self-heals; the client is being correctly refused. Persistent volume from one principal indicates a misconfigured client or a probe; the durable audit chain already carries the first occurrence per window.

<a id="keys-in-chain-passthrough-conflict"></a>
### BUSBAR-4011 — auth.chain names `keys` alongside upstream_credentials: passthrough *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `keys-in-chain-passthrough-conflict`

RETIRED. Nothing emits this code. Since BYOK-MODEL, the `keys` verifier and a passthrough member set are allowed together: a keys-verified caller whose key holds the `allow_caller_credential` grant (stated on `POST /keys` or `PATCH /keys/{id}`) brings its own provider key on the carrier the passthrough member reads (`busbar --validate` prints it), which is never the carrier the `keys` verifier reads.

**What to do:** Nothing to do. To let keys-verified callers bring their own provider key, grant `allow_caller_credential` on their key (`POST /keys`, `PATCH /keys/{id}`), naming the passthrough member sets, within the minter's `auth.policy.mint_ceilings` (a minter holding a ceiling may mint it only where the ceiling states `allow_caller_credential`).

<a id="self-subject-unsafe"></a>
### BUSBAR-4012 — Token-exchange refused an unsafe self-serve subject

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `self-subject-unsafe`

A token-exchange request presented a principal id that is unsafe as a self-serve subject — empty, containing a '/' route separator or a control character, or carrying a reserved `vk_`/`user:`/`group:` prefix — so busbar refused it with a 403. This is a CLIENT-supplied bad value, not an operator problem, so it is emitted at debug to avoid spam from a misbehaving client.

**What to do:** None — self-heals; the client must present a valid subject id. If a legitimate identity is being rejected, its id needs to be reshaped to avoid the reserved prefixes and separators.

<a id="egress-apikey-invalid-bytes"></a>
### BUSBAR-4013 — Egress API key contains invalid header bytes (auth header omitted) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `egress-apikey-invalid-bytes`

RETIRED. Nothing emits this code: a static egress credential is presented by the header auth plugin, which reports a credential with bytes invalid in a header value under its own `BUSBAR-<plugin>-NNNN` code (the plugin raised this core number before 1.6.0).

**What to do:** Nothing emits this code. Look up the plugin code in the log line on the plugin's own diagnostics page.

<a id="egress-credential-invalid-bytes"></a>
### BUSBAR-4014 — Minted egress credential contains invalid header bytes (auth header omitted) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `egress-credential-invalid-bytes`

RETIRED. Nothing emits this code: a minted egress credential comes from the credential-minting auth plugin, which reports a minted token with bytes invalid in a header value under its own `BUSBAR-<plugin>-NNNN` code.

**What to do:** Nothing emits this code. Look up the plugin code in the log line on the plugin's own diagnostics page.

<a id="egress-credential-empty"></a>
### BUSBAR-4015 — Credential source returned a 200 with an empty credential — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `egress-credential-empty`

RETIRED. Nothing emits this code: a minted egress credential comes from the credential-minting auth plugin, which reports a token endpoint answering 200 with an empty `access_token` under its own `BUSBAR-<plugin>-NNNN` code.

**What to do:** Nothing emits this code. Look up the plugin code in the log line on the plugin's own diagnostics page.

<a id="egress-credential-mint-failed"></a>
### BUSBAR-4016 — Credential mint (refresh) failed; retrying — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `egress-credential-mint-failed`

RETIRED. Nothing emits this code: a minted egress credential comes from the credential-minting auth plugin, which reports a failed mint under its own `BUSBAR-<plugin>-NNNN` code.

**What to do:** Nothing emits this code. Look up the plugin code in the log line on the plugin's own diagnostics page.

<a id="trust-sweep-not-attempted"></a>
### BUSBAR-4017 — Scheduled trust sweep could not be attempted (registration not contacted) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `trust-sweep-not-attempted`

RETIRED. Nothing emits this code: the trust book demotes a drifted counterparty and clears it without logging a code.

**What to do:** Nothing emits this code.

<a id="trust-sweep-contact-failed"></a>
### BUSBAR-4018 — Scheduled trust sweep could not authenticate the upstream (failed contact recorded) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `trust-sweep-contact-failed`

RETIRED. Nothing emits this code, and no anomaly breaker counts a failed contact toward suspension (there is none). A registration stops serving only on a drift or an operator's suspension.

**What to do:** Nothing emits this code.

<a id="trust-upstream-drifted"></a>
### BUSBAR-4019 — Upstream drifted from the approved pin (registration demoted) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `trust-upstream-drifted`

RETIRED. Nothing emits this code: the trust book demotes a drifted counterparty and clears it without logging a code.

**What to do:** Nothing emits this code.

<a id="trust-recovery-held"></a>
### BUSBAR-4020 — Clean trust observation held (recovery backoff not yet elapsed) — RETIRED *(retired)*

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `trust-recovery-held`

RETIRED. Nothing emits this code: the trust book demotes a drifted counterparty and clears it without logging a code.

**What to do:** Nothing emits this code.

<a id="trust-registration-suspended"></a>
### BUSBAR-4021 — Anomaly breaker suspended a trust registration — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `trust-registration-suspended`

RETIRED. Nothing emits this code: no anomaly breaker suspends a trust registration. The one breaker that was to raise it was never armed (no configuration set its thresholds) and is deleted, so a registration stops serving only on a drift or an operator's suspension.

**What to do:** Nothing emits this code.

<a id="trust-sweep-panicked"></a>
### BUSBAR-4022 — Scheduled trust sweep panicked (job continues) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `trust-sweep-panicked`

RETIRED. Nothing emits this code: the trust book demotes a drifted counterparty and clears it without logging a code.

**What to do:** Nothing emits this code.

<a id="token-issuer-sweep-failed"></a>
### BUSBAR-4023 — Token issuer expired-record sweep failed (retrying next tick)

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `token-issuer-sweep-failed`

The core token issuer's sweep of expired records failed for a tick — typically a transient store hiccup — so busbar retries on the next tick. Expired records simply linger until a sweep succeeds. Warned once on entry to the failing state; recurrence logs at debug so a persistent store problem cannot spam.

**What to do:** None if it clears on the next tick. Sustained failures indicate a token issuer store problem worth investigating; expired records accumulate until a sweep succeeds.

<a id="request-signing-hmac-init-failed"></a>
### BUSBAR-4024 — Request-signing HMAC-SHA256 init failed — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `request-signing-hmac-init-failed`

RETIRED. Initializing HMAC-SHA256 for per-request egress signing failed, which was documented as unreachable (HMAC-SHA256 accepts a key of any length). Request signing is no longer the host's, and nothing raises this code.

**What to do:** Nothing emits this code.

<a id="token-issuer-ephemeral-signing-key"></a>
### BUSBAR-4025 — The token issuer generated its signing key and keeps it in the core store (no signing_key set)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `token-issuer-ephemeral-signing-key`

The core token issuer has no `signing_key` configured, so busbar generated one ES256 signing key for the deployment and keeps it in the core store, sealed under `auth.signing_key`. It is generated once: after a restart, and on every node that shares the store and `auth.signing_key`, the issuer signs with the kept key, so the tokens it issued keep verifying. A node that cannot open the kept key serves no issuer rather than generate a second key.

**What to do:** Nothing is needed for issued tokens to outlive a restart. To hold the issuer's signing key in your own secret store instead, set the issuer section's `signing_key` to a secret reference. Keep the core store and `auth.signing_key` (rotate it as the configuration guide describes, which re-seals the kept key): without them the kept key cannot be read.

<a id="admin-auth-chain-empty"></a>
### BUSBAR-4026 — admin_auth chain is EMPTY (it identifies no one; 1.6.0 has no open admin posture)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-auth-chain-empty`

An EMPTY admin_auth chain was seen. 1.6.0 has no anonymous admin posture: an empty chain identifies no one, so it admits no admin request and earns no scope. Boot and `busbar --validate` refuse `auth.admin_auth: []`, and the live `PUT /api/v1/admin/admin-auth` refuses an empty chain.

**What to do:** Delete the auth.admin_auth line to use the default chain `[<operator>, keys]`, where `<operator>` is the name of your identity-providers entry for the first-party plugin that states the operator credential (its `module:` is the name that plugin's own documentation gives). Give that entry `settings: {sha256: "<digest>"}`, where `<digest>` is the SHA-256 of your operator bearer secret as 64 lower-case hex characters. To mint a token and its digest: `token=$(openssl rand -base64 32); printf %s "$token" | openssl dgst -sha256 -r | cut -d' ' -f1`. Keep the token as a secret and send it as `Authorization: Bearer` followed by the token. Or list the admin providers you use in auth.admin_auth.

<a id="admin-createkey-malformed-body"></a>
### BUSBAR-4027 — create_key request body failed to parse (client 400)

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `admin-createkey-malformed-body`

A create_key request body did not parse as valid JSON, so busbar returns a generic 400. The body carries secrets (an AWS secret_access_key, the bearer being minted), so only its byte length is logged, never the raw error or an input fragment. This is a CLIENT-side bad request, not an operator problem, so it is emitted at debug.

**What to do:** None — self-heals; the client must send well-formed JSON. Persistent volume from one caller indicates a broken client worth fixing, but it is not a busbar fault.

<a id="createkey-unknown-pool"></a>
### BUSBAR-4028 — create_key allowed_<root term> names an unconfigured member set (key still created) — RETIRED *(retired)*

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `createkey-unknown-pool`

RETIRED. Nothing emits this code: create_key stores each `allowed_<root term>` name as given and does not look it up among the configured member sets, so a name that matches no set is not reported. It grants nothing until a member set of that name exists.

**What to do:** Nothing emits this code. Check the key's `allowed_<root term>` grant against the member sets a plane serves when a key is refused a set it should reach.

<a id="admin-updatekey-malformed-body"></a>
### BUSBAR-4029 — update_key request body failed to parse (client 400)

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `admin-updatekey-malformed-body`

An update_key request body did not parse as valid JSON, so busbar returns a generic 400, logging only the body's byte length (never the raw serde error or an input fragment). Mirror of BUSBAR-4027 for the update path. This is a CLIENT-side bad request, so it is emitted at debug.

**What to do:** None — self-heals; the client must send well-formed JSON. Persistent volume from one caller indicates a broken client worth fixing.

<a id="auth-sender-constraint-refused"></a>
### BUSBAR-4032 — Sender-constrained credential refused

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `auth-sender-constraint-refused`

A key-bound token or a proof-of-possession presentation was refused because its sender constraint was not met or cannot be verified here

**What to do:** Have the client present its key-bound token with the proof of possession the refusal names (an issuer that verifies such proofs must be configured) or an unbound token; if the IdP binds tokens for bearer-only clients, change the IdP client

<a id="login-throttled-source"></a>
### BUSBAR-4033 — Sign-in throttled (credential form or redirect start)

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `login-throttled-source`

One client source (an IPv4 address, or an IPv6 /64 with /48 and /32 aggregates) spent its per-source budget inside the window: on the credential form, the failure ceiling or the submission rate (typically one client spraying many usernames); on a redirect sign-in start, the submissions a minute that starts share with credential form submissions. busbar answered 429 with Retry-After without calling the login plugin. The first refusal per source and window latches and is logged at warn; its audit row (`auth.login_throttled`) is written within the node's budget of 60 rejection rows a minute, and a row over that budget is counted in the `auth.login_throttled.suppressed` summary instead. Later refusals in the window log at debug.

**What to do:** None for a single client. If every user arrives from one address (an ingress or load balancer), configure `client_address.trusted_proxies` so busbar sees the real client address.

<a id="login-global-alarm"></a>
### BUSBAR-4034 — Credential sign-in failures passed the global alarm threshold

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `login-global-alarm`

More than `auth.login_limits.global.max_failures_per_minute` credential sign-in failures happened on this node in one minute: the shape of a distributed password spray. busbar does not refuse everyone; while the alarm holds it cuts each source's failure ceiling to a quarter and its submission rate to a third, and records `auth.login_alarm`. Warned once per trip; the clear is logged at info.

**What to do:** Investigate the spray (sources, targeted accounts in the audit log). Put a WAF rate limit in front of `POST /auth/token` if it persists.

<a id="login-limiter-store-unavailable"></a>
### BUSBAR-4035 — Login attempt limiter cannot reach the core store (sign-ins refused)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `login-limiter-store-unavailable`

The per-account limiter keeps its counts in the core store so they hold fleet-wide. The store failed, was absent, or a compare-and-swap could not settle, so busbar fails closed: every credential sign-in answers 503 "Couldn't reach your provider" with Retry-After and the login plugin is not called (a sign-in could not finish anyway: issuing the key writes to the same store). Warned on entering the state and logged on recovery.

**What to do:** Restore the core store (`store:`). Sign-ins resume on their own once it answers.

<a id="login-client-address-unknown"></a>
### BUSBAR-4036 — Client address unknown: one shared per-source login budget

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `login-client-address-unknown`

busbar could not tell who sent a request: the server has no socket peer (an embedded server), a trusted proxy forwarded an unparseable hop, or a private or loopback peer sent `X-Forwarded-For` or `Forwarded` while `client_address.trusted_proxies` is empty, which means an ingress sits in front of busbar and every user would otherwise share one bucket. Every such sign-in request is judged in one shared per-source bucket (sign-in begins, callbacks and credential form submissions of every unknown client together), so behind an ingress all users share one budget; the per-account limiter still applies. An admin request from an unknown source is never counted or throttled by the admin door's per-source budget of refused admin credentials (`auth.login_limits.admin`), which judges known sources only. Warned once, then at debug.

**What to do:** List the ingress or load balancer addresses in `client_address.trusted_proxies` (and set `client_address.header` if it sends `Forwarded`).

<a id="login-limiter-disabled"></a>
### BUSBAR-4037 — A login attempt limiter is disabled

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `login-limiter-disabled`

`auth.login_limits.per_source.enabled` or `auth.login_limits.global.enabled` is false. That is allowed for a site whose WAF already does this, and logged at every boot and reload so it is never silent. The per-account limiter cannot be disabled.

**What to do:** Re-enable it, or confirm that a WAF in front of busbar rate-limits `POST /auth/token`.

<a id="admin-auth-throttled-source"></a>
### BUSBAR-4038 — Admin door: a source's refused-credential budget is spent

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `admin-auth-throttled-source`

A source presented `auth.login_limits.admin.max_failures` admin credentials that were refused inside the window. Further admin requests from it get 429 `rate_limited` (BUSBAR-8108) with the real Retry-After, before any credential is judged. Requests that present no credential are never counted. Logged at warn and audited (`admin.auth_throttled`) once per source and window.

**What to do:** Check who is guessing the admin credential from that source. Use a long random operator token: at least 32 random bytes (for example `openssl rand -hex 32`).

<a id="login-limiter-no-key"></a>
### BUSBAR-4039 — Credential sign-in refused: no signing key to key the login limiter

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `login-limiter-no-key`

The per-account limiter keys accounts with an HMAC derived from `auth.signing_key`, so every node computes the same key over the shared store. No signing key is configured, so busbar refuses each credential sign-in with 503 and does not call the plugin; it never falls back to a per-node random key, which would split the budget silently. Such a deployment cannot issue keys either. Warned once, then at debug.

**What to do:** Configure `auth.signing_key` (`busbar --generate-signing-key`).

<a id="login-provider-breaker-open"></a>
### BUSBAR-4040 — Credential method held open after repeated provider outages

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `login-provider-breaker-open`

The login plugin answered `Outage` (directory or IdP unreachable) five times within a minute. busbar answers sign-ins for that method with 503 "Couldn't reach your provider" and Retry-After: 30 for 30 seconds, without calling the plugin and without counting the attempts against anyone, so an outage does not throttle every user. Warned each time it opens.

**What to do:** Restore the directory or identity provider the method uses.

<a id="login-account-throttle-sustained"></a>
### BUSBAR-4041 — An account has been throttled for more than four consecutive windows

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `login-account-throttle-sustained`

Someone keeps spending one account's failure budget, window after window. busbar keeps refusing (inside busbar only; the directory is protected), but the real user cannot sign in either. The log carries the account's key fingerprint, never the name. Warned once per window while it lasts.

**What to do:** Treat it as a security event: find the sources in the audit log and block them upstream. Tell the user; consider a trusted network path for them.

<a id="admin-operator-token-short"></a>
### BUSBAR-4042 — Operator token is shorter than 32 bytes — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-operator-token-short`

RETIRED. Nothing emits this code: in 1.6 config.yaml holds the operator token's SHA-256 (`settings: {sha256: ...}`), never the token, so busbar cannot see the token's length at boot or reload. Its entropy is still the only thing between an online guesser and the admin API.

**What to do:** Nothing emits this code. Use at least 32 random bytes for the operator token (for example `openssl rand -hex 32`) and configure its SHA-256.

<a id="self-mint-held"></a>
### BUSBAR-4043 — Self-serve sign-in or refresh refused: the subject's key is on hold

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `self-mint-held`

A self-serve sign-in (POST /auth/token or the hosted login) or a Refresh was refused because the subject's key is on hold: an administrator disabled it, an administrator revoked it, it was issued through a different identity provider, or the subject itself is held by a principal transition. Nothing is written: the key is not re-enabled, no sibling key is minted, and its old tokens stay dead. The caller gets a 403 that names the reason, and the admin audit log records `self_serve.mint` as `rejected` on `key:<id>#<reason>` (or `subject:<subject>#on_hold`). This is a client-side state, so it is emitted at debug.

**What to do:** Nothing, if the hold is intended. To let the user back in: for a disabled key, PATCH /api/v1/admin/keys/{id} with `enabled: true` (the same key comes back and its earlier tokens work again). For a revoked key, or a key issued through another provider, DELETE /api/v1/admin/keys/{id}: the next sign-in issues a new key with a new id, and every old token stays dead. A revoked key is never re-enabled.

<a id="revoked-key-reenable-refused"></a>
### BUSBAR-4044 — Admin request to re-enable a revoked key refused (revoked is terminal)

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `revoked-key-reenable-refused`

A PATCH /api/v1/admin/keys/{id} asked for `enabled: true` on a revoked key. Revoked is terminal: no admin request, sign-in or refresh ever re-enables a revoked key. The request is answered 409 `conflict` with this code, nothing is written, and the admin audit log records `key.patch` as `rejected`. This is a client-side request, so it is emitted at debug.

**What to do:** Leave the key revoked. To give a self-serve user a working key again, DELETE the revoked key: their next sign-in issues a new key with a new id. For an admin-minted key, mint a new one.

<a id="login-throttled-account"></a>
### BUSBAR-4045 — Credential sign-in throttled: the account's failure ceiling is reached

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `login-throttled-account`

A hosted credential sign-in (`POST /auth/token` with a login cookie) named an account that already has `max_failures` failed attempts inside its failure window, counted fleet-wide in the core store and keyed on an HMAC of the normalised account name (never the name). busbar answered 429 "Too many sign-in attempts" with Retry-After and did NOT call the login plugin, so the directory saw no bind. The first refusal per account and window latches and is logged at warn; its audit row (`auth.login_throttled`) is always written, once per account and window, and spends none of the node's budget of 60 rejection rows a minute; when the node's audit latch table is full, each such refusal is logged at warn and its row is written without a latch (so either may repeat within the window), still spending none of that budget, so no number of other accounts' lockouts hides it (their number is bounded by the node's credential submission ceiling). Later refusals in the window log at debug.

**What to do:** None for a single burst: it expires on its own. Repeated refusals for one account are a targeted attack or a user who forgot a password: see BUSBAR-4041. Keep `browser_login.max_failures` x ceil(directory reset window / failure window) below the directory's lockout threshold.

<a id="delegate-mint-disabled"></a>
### BUSBAR-4046 — Delegated mint refused: delegated_mint is disabled

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `delegate-mint-disabled`

A verified caller asked `POST /auth/delegate` for a delegated token, but `auth.policy.delegated_mint.enabled` is false, so nothing may delegate. Live delegated tokens stay valid until their expiry.

**What to do:** Enable `auth.policy.delegated_mint` if this deployment delegates credentials.

<a id="delegate-principal-not-allowed"></a>
### BUSBAR-4047 — Delegated mint refused: the key is not an allowed principal

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `delegate-principal-not-allowed`

The caller's root key is not listed by id, group or labels in `auth.policy.delegated_mint.principals`.

**What to do:** Add the key, its group or its labels to `delegated_mint.principals`, or mint with an allowed key.

<a id="delegate-caller-refused"></a>
### BUSBAR-4048 — Delegated mint refused: this kind of caller cannot delegate

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `delegate-caller-refused`

Only a verified stored key (`bbk_`) or a delegated token (`bbd_`) may delegate. A synthesized principal, a ticket, a nested or hook child unit, an admin key and a credential verified under another governance are refused.

**What to do:** Mint with a stored data-plane key.

<a id="delegate-sender-constrained"></a>
### BUSBAR-4049 — Delegated mint refused: a sender-constrained presentation

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `delegate-sender-constrained`

A sender-constrained (proof-of-possession) presentation never yields a plain bearer delegate, the same rule `/auth/token` applies.

**What to do:** Present the key as a plain bearer credential.

<a id="delegate-subject-held"></a>
### BUSBAR-4050 — Delegated mint refused: the key's subject is held

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `delegate-subject-held`

The root key's linked identity is held (a self-serve hold or an offboarding hold of its identity provider), so it may not delegate.

**What to do:** Release the hold if the subject is active.

<a id="delegate-scope-refused"></a>
### BUSBAR-4051 — Delegated mint refused: a scope is invalid or not held

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `delegate-scope-refused`

Every kind must be a plane-declared grant kind with an explicit, non-empty list, never `*`, and each scope must be one the caller holds.

**What to do:** Ask for a subset of the caller's own scopes.

<a id="delegate-audience-refused"></a>
### BUSBAR-4052 — Delegated mint refused: the audience differs from the caller's

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `delegate-audience-refused`

A delegate keeps its caller's audience. A stated `audience` other than the caller's own is refused.

**What to do:** Omit `audience`, or state the caller's own.

<a id="delegate-ttl-refused"></a>
### BUSBAR-4053 — Delegated mint refused: the TTL is not allowed

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `delegate-ttl-refused`

`ttl_secs` must be above zero and at most min(`delegated_mint.max_ttl`, `auth.policy.max_ttl`); the expiry is also clamped to the caller's own, and a caller with no time left is refused.

**What to do:** Ask for a shorter TTL.

<a id="delegate-depth-exceeded"></a>
### BUSBAR-4054 — Delegated mint refused: delegation depth exceeded

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `delegate-depth-exceeded`

A delegate of a delegate counts one level per ancestor; the chain may not exceed `delegated_mint.max_depth` (at most 3).

**What to do:** Mint from a shallower credential, or raise `max_depth`.

<a id="delegate-ceiling-refused"></a>
### BUSBAR-4055 — Delegated mint refused: spend ceiling refused

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `delegate-ceiling-refused`

The spend ceiling asked for (or required by `require_ceiling`) is not allowed: zero, above `max_ceiling_micros`, or not enforced by this build.

**What to do:** Omit or lower `spend_ceiling_micros`.

<a id="delegate-rate-limited"></a>
### BUSBAR-4056 — Delegated mint or revoke refused: rate limited

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `delegate-rate-limited`

Mints and revokes are counted per root key, per node, in memory, against `delegated_mint.rate`; the window is spent. A node tracks at most 65,536 root keys at once: while every tracked root key is inside its window, a root key it does not yet track is refused the same way until one window ends.

**What to do:** Retry after the window.

<a id="delegate-token-too-large"></a>
### BUSBAR-4057 — Delegated mint refused: the token would be too large

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `delegate-token-too-large`

An encoded delegated token above 4096 bytes is refused at mint.

**What to do:** Ask for fewer scopes.

<a id="delegate-signer-unavailable"></a>
### BUSBAR-4058 — Delegated credential refused: no delegate signer

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `delegate-signer-unavailable`

No `auth.signing_key` is configured, or the delegate keyset could not sign: the node holds no delegate keys, the keyset refused its claims, or the random source failed. The mint (`POST /auth/delegate`) or the revoke (`DELETE /auth/delegate/<id>`) is answered 503 and nothing is minted or revoked. Verifying a delegated token never reports this code: a token the verifier refuses is answered 401.

**What to do:** Configure `auth.signing_key`. When it is configured and the refusal persists, the node cannot sign: retry, and check the host's entropy source if it recurs.

<a id="delegate-revoke-store-unavailable"></a>
### BUSBAR-4059 — Delegated token revoke refused: the store is unavailable

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `delegate-revoke-store-unavailable`

A revoke writes one entry to the identity store; the store did not take it, so the token is not revoked.

**What to do:** Restore the core store and retry the revoke.

<a id="token-exchange-self-mint-disabled"></a>
### BUSBAR-4060 — Token-exchange refused: self-serve minting is disabled

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `token-exchange-self-mint-disabled`

A verified identity asked `POST /auth/token` for a self-serve key, but `auth.policy.self_mint` is false. The caller gets a 403 with this code and the admin audit log records `self_serve.mint` as `rejected` on `exchange:<module>#self_mint_disabled`, at most once per principal per 60 seconds (repeats are counted: the next row for that key, written at its next refusal or by itself within two windows, ends its resource in `;suppressed=<n>`, so an exact-match filter on the resource misses those rows; match on the `exchange:<module>#<reason>` prefix). Nothing is minted. Only a caller the data chain verified reaches this refusal.

**What to do:** Nothing, if self-serve minting is meant to be off. To let users mint their own keys, set `auth.policy.self_mint` to true.

<a id="token-exchange-unbound"></a>
### BUSBAR-4061 — Token-exchange refused: no self-serve grant for this identity

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `token-exchange-unbound`

A verified identity asked `POST /auth/token` for a self-serve key, but none of its roles is bound under the identity provider that verified it, or the bound role names no `group` to charge. The caller gets a 403 with this code and the admin audit log records `self_serve.mint` as `rejected` on `exchange:<module>#unbound`, at most once per principal per 60 seconds (repeats are counted: the next row for that key, written at its next refusal or by itself within two windows, ends its resource in `;suppressed=<n>`, so an exact-match filter on the resource misses those rows; match on the `exchange:<module>#<reason>` prefix). Nothing is minted. Only a caller the data chain verified reaches this refusal.

**What to do:** Add a role binding with a `group` for the identity's role under that identity provider, or leave the identity without a self-serve key.

<a id="token-exchange-over-ceiling"></a>
### BUSBAR-4062 — Token-exchange refused: the key would be over the mint ceiling

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `token-exchange-over-ceiling`

A verified identity asked `POST /auth/token` for a self-serve key that `auth.policy` does not allow: its TTL, binding mode or scopes exceed the block or per-role mint ceilings. The caller gets a 403 with this code (the ceiling that bit is not named to the caller) and the admin audit log records `self_serve.mint` as `rejected` on `exchange:<module>#over_ceiling`, at most once per principal per 60 seconds (repeats are counted: the next row for that key, written at its next refusal or by itself within two windows, ends its resource in `;suppressed=<n>`, so an exact-match filter on the resource misses those rows; match on the `exchange:<module>#<reason>` prefix). Nothing is minted.

**What to do:** Raise the ceiling in `auth.policy` (`max_ttl`, `binding_modes`, the per-role `mint_ceilings`) if the grant is intended, or narrow the role binding.

<a id="token-exchange-replay-lost"></a>
### BUSBAR-4063 — Token-exchange refused: the credential was already exchanged

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `token-exchange-replay-lost`

A verified identity's single-use credential had already been claimed by an earlier exchange, so this one is refused. The caller still receives the one uniform unverified 401, so a replay learns nothing about the credential; the node logs this code at WARN at most once per principal per 60 seconds and the admin audit log records `self_serve.mint` as `rejected` on `exchange:<module>#replay_lost`, at most once per principal per 60 seconds (repeats are counted: the next row for that key, written at its next refusal or by itself within two windows, ends its resource in `;suppressed=<n>`, so an exact-match filter on the resource misses those rows; match on the `exchange:<module>#<reason>` prefix).

**What to do:** Nothing for a single replay. Repeated rows for one principal point to a client that exchanges the same credential twice or to a captured credential being replayed; revoke the credential at the identity provider.

<a id="login-authorize-origin-refused"></a>
### BUSBAR-4064 — Hosted sign-in refused: the plugin's authorization URL is off the provider's origin

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `login-authorize-origin-refused`

A login plugin answered a sign-in BEGIN with an authorization URL whose origin is not one the provider's settings declare (`authorize_base`, `authorization_endpoint` or `authorize_url`). The browser is sent nowhere: the user sees a 502 and the refusal is audited as a failed security check. The line names the method and the refused origin, never the URL's path or query. A plugin that does this is misconfigured or compromised.

**What to do:** Check that the provider's authorization setting names the endpoint the plugin signs in through (its issuer is not one), then check the plugin.

<a id="login-authorize-url-refused"></a>
### BUSBAR-4065 — Hosted sign-in refused: the plugin's authorization URL cannot be sent to a browser

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `login-authorize-url-refused`

A login plugin answered a sign-in BEGIN with an authorization URL that is not an absolute `https` URL (`http` only on a loopback host), carries user info, or is not spelled in printable ASCII, so core will not put it in a `Location` header. The user sees a 502 and no login cookie is set.

**What to do:** Fix the login plugin or its settings so its authorization URL is an absolute `https` URL with no user info.

<a id="login-state-unsealed"></a>
### BUSBAR-4066 — Hosted sign-in refused: the login plugin's state was not sealed

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `login-state-unsealed`

A redirect sign-in BEGIN reached the login page without the plugin's state sealed for the login cookie, so its callback could never complete. The user sees a 502 and no login cookie is set. This is a defect in the sign-in path, not a user error.

**What to do:** Capture the line's method and report it as a bug; sign-ins through that method fail until it is fixed.

<a id="login-state-too-large"></a>
### BUSBAR-4067 — Hosted sign-in refused: the login plugin's state does not fit the login cookie

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `login-state-too-large`

The login plugin's sealed state makes the login cookie larger than 4096 bytes, the most every browser keeps for one cookie. The cookie is refused rather than cut: the user sees a 502 and no cookie is set. The line names the method, the cookie's size and the cap.

**What to do:** Reduce what the login plugin keeps in its state (fewer or shorter scopes or parameters), or use a plugin version that keeps less.

<a id="login-plugin-not-run"></a>
### BUSBAR-4068 — Hosted sign-in callback refused: the login plugin could not be started

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `login-plugin-not-run`

A redirect sign-in callback passed core's checks, but its login plugin was never entered: no login offload permit came free in time (see BUSBAR-4002), the method is no longer bound, or the callback's redirect address is not this generation's. The user sees a 503 and may retry; the sign-in is audited as an outage.

**What to do:** If BUSBAR-4002 is logged too, a login plugin is not returning: restore it. Otherwise check that the provider's auth plugin is running and its `browser_login` is still configured.

<a id="login-plugin-deadline-exceeded"></a>
### BUSBAR-4069 — Login plugin step dropped at core's deadline (sign-in refused, retryable)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `login-plugin-deadline-exceeded`

A login plugin did not answer one login step (a begin, a callback or a credential check) within core's 30 s step deadline. Core drops the step, releases its offload permit so a wedged plugin cannot hold one for ever, and refuses the sign-in with a 503 the user may retry. The line names the method and the step.

**What to do:** Investigate the login plugin: its directory bind or identity-provider round trip is hanging. Sign-ins through that method fail until it answers within the deadline.

<a id="login-begin-ceiling"></a>
### BUSBAR-4070 — Hosted sign-in begin throttled: the node's begin ceiling is spent

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `login-begin-ceiling`

This node started as many redirect sign-ins in the current minute as its begin ceiling allows, whatever their sources, so the next begin is answered 429 with Retry-After before any plugin call. Each begin takes a login offload permit and a plugin call, so the ceiling keeps a flood from unknown or many sources from starving sign-ins. The first refusal per minute (each ceiling its own) is logged at warn and always audited, under source node and outside the node's budgets of login audit rows; later ones log at debug. Credential sign-in begins take a node ceiling of their own at the same cap (limiter=credential_begin_ceiling, also with the per-source limiter disabled), counted apart from the redirect begins and callbacks, before the begin step.

**What to do:** If the traffic is real, spread sign-ins over more nodes; if it is a flood, block its sources upstream. Configure `client_address.trusted_proxies` so per-source limits see real client addresses.

<a id="login-callback-throttled"></a>
### BUSBAR-4071 — Hosted sign-in callback or credential form submission throttled: the source or the node spent its budget

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `login-callback-throttled`

One client source sent more sign-in callbacks in the minute than its per-source budget, replayed or mismatched ones included (for example one login cookie replayed for its whole life), or this node took as many callbacks in the minute as its callback ceiling allows (20 x per_source.max_submissions_per_minute, whatever their sources and also with the per-source limiter disabled; counted apart from sign-in begins, so a begin flood never refuses a callback). The callback is answered 429 with Retry-After before the state claim, the store or the plugin is reached. With the per-source limiter disabled the node ceiling is the only bound: one replayed login cookie can spend it, and honest sign-ins on this node are then refused with this code until the minute passes. The first refusal per source and minute is logged at warn; its audit row (`auth.login_throttled`) is written within the node's budget of 60 rejection rows a minute, and a row over that budget is counted in the `auth.login_throttled.suppressed` summary instead. The node ceiling's first refusal each minute is logged at warn and always audited, under source `node` and outside that budget. Later refusals in the minute log at debug. Credential form submissions take a node ceiling of their own at the same cap (limiter=credential_submit_ceiling, also with the per-source limiter disabled), counted apart from every begin and callback, and charged to its source's per-source budget before that ceiling is spent (so a source over its own budget never spends the node's): the next submission is answered 429 before its state claim, the store or the plugin is reached; its first refusal each minute is logged at warn and always audited, under source node and outside that budget.

**What to do:** If one source is refused, it spent its own per-source budget: a replayed login cookie is charged to its source before the node ceiling is spent, so it cannot spend the node's; nothing to do for a single client. If every user arrives from one address (an ingress or load balancer), configure `client_address.trusted_proxies` so busbar sees the real client address. If honest sign-ins are refused by the node ceiling while `auth.login_limits.per_source` is disabled, enable it: the per-source limiter is the remedy, as it keeps one source (one replayed cookie) from spending the node's ceiling. If the node ceiling is reached with the per-source limiter on, the sign-ins come from many sources: spread them over more nodes, or block the sources upstream.

<a id="self-key-binding-adopted"></a>
### BUSBAR-4072 — A provider-less self-serve key was adopted by the first provider to sign its subject in

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `self-key-binding-adopted`

A self-serve key carried from 1.5.5 names no identity provider when the 1.5.5 configuration named more than one provider able to mint self keys, because the upgrade cannot tell whose the key was. The first token exchange for the key's subject adopted the key for the identity provider that verified the caller; from then on every other provider is refused for that subject (BUSBAR-4043). The adoption is recorded in the admin audit log as `self_serve.adopt` / `applied` on `subject:<subject>#provider:<provider>`, and this line names the subject and the provider, never the key. It is logged once per adoption.

**What to do:** Nothing, if the provider is the one that subject signed in through on 1.5.5. Otherwise the subject text was claimed by another provider's identity: DELETE /api/v1/admin/keys/{id} for that key, and the subject's next sign-in issues a new key through the right provider. A configuration that names one self-minting provider before the upgrade has that provider stamped on every carried key, so no key is adopted.

<a id="auth-caller-key-refused"></a>
### BUSBAR-4073 — The key a caller brought on its passthrough carrier was refused

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `auth-caller-key-refused`

A request was routed to a member set whose members are `upstream_credentials: passthrough` (the caller brings its own upstream key), and the key the caller presented on the carrier assembly fixed for it was refused, by the upstream (401 or 403) or by the member's outbound auth. The upstream's own answer is not relayed: the request is answered 401 (`the credential was not accepted`), naming the carrier and never the key, with no Retry-After, and nothing is charged to the member. The walk ends at that member: no other member of the set is tried with the same key. Each refusal is counted (`busbar_caller_credential_refused_total`, cause `refused`) and audited (`egress.caller_credential_refused`, under the caller's verified principal) at most once per member set per minute, with that set's repeats counted.

**What to do:** Have the caller present a valid key for the member's provider on the named carrier. The key is the caller's own: no Busbar setting makes a refused key valid.

<a id="auth-caller-key-absent"></a>
### BUSBAR-4074 — A caller brought no upstream key on its passthrough carrier

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `auth-caller-key-absent`

A request was routed to a member set whose members are `upstream_credentials: passthrough` (the caller brings its own upstream key), but the head held no key on the carrier assembly fixed for it (absent or empty). An empty key is never sent: the request is answered 401 (`authentication required`), naming the carrier, with no Retry-After, and nothing is charged to the member. Each refusal is counted (`busbar_caller_credential_refused_total`, cause `absent`) and audited (`egress.caller_credential_refused`, under the caller's verified principal) at most once per member set per minute, with that set's repeats counted.

**What to do:** Have the caller present its own provider key on the named carrier (`busbar --validate` prints the carrier each passthrough member reads), or use `upstream_credentials: own`.

## 5xxx — Proxy & routing

<a id="routing-policy-failed-on-error-fallback"></a>
### BUSBAR-5005 — Routing policy failed; on_error fallback applied

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `routing-policy-failed-on-error-fallback`

A routing hook (a decision gate or the member set's routing policy) returned an ERROR while deciding a request, so busbar went on to its configured fallback hooks and then its `on_error` fallback. A hook binary that is down, crashing, or returning garbage degrades every request in the set to the fallback. Warned once per fault window (until the hook answers again); continued failures log at debug.

**What to do:** Fix the routing-policy hook — check that its process is running, reachable, and returning a valid decision. The member set serves via `on_error` until it recovers.

<a id="routing-policy-deadline-exceeded"></a>
### BUSBAR-5006 — Routing policy deadline exceeded; on_error fallback applied

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `routing-policy-deadline-exceeded`

A routing hook (a decision gate or the member set's routing policy) did not answer within its configured timeout, so busbar went on to its configured fallback hooks and then its `on_error` fallback. A slow hook adds latency to every request in the set. Warned once per fault window (until the hook answers again); continued timeouts log at debug.

**What to do:** Investigate why the routing-policy hook is slow (overload, blocking I/O, an undersized deadline). Tune the hook or raise its configured timeout if the latency is legitimate.

<a id="on-error-fallback-answered"></a>
### BUSBAR-5007 — on_error fallback hook answered for the failed gate

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `on-error-fallback-answered`

After a routing gate failed, one of its configured `on_error` fallback hooks answered and decided the request. This is a RECOVERY signal: the fallback chain did its job.

**What to do:** None — informational. The paired gate-failure diagnostic (BUSBAR-5005/5006) names the primary hook to fix.

<a id="on-error-fallback-hook-failed"></a>
### BUSBAR-5008 — on_error fallback hook failed; continuing down the chain

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `on-error-fallback-hook-failed`

An `on_error` fallback hook itself returned an error, so busbar continued down the fallback chain to the next link (or the reserved terminal). The fallback chain meant to cover a broken primary is itself partly broken. Warned once per fault window.

**What to do:** Fix the failing fallback hook. The request is still served by a later chain link or the terminal policy, but the chain has less depth than configured.

<a id="on-error-fallback-deadline-exceeded"></a>
### BUSBAR-5009 — on_error fallback hook deadline exceeded; continuing down the chain

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `on-error-fallback-deadline-exceeded`

An `on_error` fallback hook exceeded its deadline, so busbar continued down the fallback chain. Warned once per fault window; continued timeouts log at debug.

**What to do:** Investigate why the fallback hook is slow, or raise its timeout if the latency is expected. The chain still resolves via a later link or the terminal policy.

<a id="decision-gate-rejected"></a>
### BUSBAR-5019 — Decision gate rejected the request

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `decision-gate-rejected`

A decision-gate hook rejected the request; busbar returns the gate's clamped status and sanitized message in the client's native envelope. Normal policy enforcement.

**What to do:** None — self-heals per request; the ROUTE_POLICY rejection counters carry the volume.

<a id="decision-gate-restrict-weighted-escape"></a>
### BUSBAR-5020 — Decision gate restrict left no eligible lane; on_empty: weighted escape

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `decision-gate-restrict-weighted-escape`

A decision gate's restrict left no eligible lane, and its `on_empty` policy is `weighted`, so busbar skips that restriction and falls back to weighted selection across the full member set. Normal advisory-restrict behavior.

**What to do:** None — self-heals per request. If the restriction should be enforced strictly, set its `on_empty` to reject.

<a id="decision-gate-restrict-reject"></a>
### BUSBAR-5021 — Decision gate restrict left no eligible lane (on_empty: reject)

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `decision-gate-restrict-reject`

A decision gate's restrict left no eligible lane and its `on_empty` policy is reject (fail-closed), so busbar refuses the request with HTTP 503: core's `A required gate could not complete. Please retry shortly.` at the hook stage, or `No upstream satisfies a required gate's restriction. Please retry shortly.` when a spill lands in a member set the restriction leaves empty, rather than route to an ineligible lane. This is the correct compliance behavior.

**What to do:** None — self-heals per request; the counters carry the volume. If rejections are unexpected, review the member set's membership tags against the restrict's required tags.

<a id="routing-policy-rejected"></a>
### BUSBAR-5022 — Routing policy rejected the request

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `routing-policy-rejected`

A routing-policy hook rejected the request; busbar returns the policy's clamped status and sanitized message in the client's native envelope. Normal policy enforcement.

**What to do:** None — self-heals per request; the ROUTE_POLICY rejection counters carry the volume.

<a id="routing-policy-restrict-weighted-escape"></a>
### BUSBAR-5023 — Routing policy restrict left no eligible lane; on_empty: weighted escape

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `routing-policy-restrict-weighted-escape`

A routing policy's restrict left no eligible lane and its `on_empty` is `weighted`, so busbar escapes to full-set weighted selection. Normal advisory-restrict behavior.

**What to do:** None — self-heals per request. Set `on_empty` to reject if the restriction must be enforced strictly.

<a id="routing-policy-restrict-reject"></a>
### BUSBAR-5024 — Routing policy restrict left no eligible lane (on_empty: reject)

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `routing-policy-restrict-reject`

A routing policy's restrict left no eligible lane and its `on_empty` is reject (fail-closed), so busbar refuses the request with HTTP 503: core's `A required gate could not complete. Please retry shortly.` at the hook stage, or `No upstream satisfies a required gate's restriction. Please retry shortly.` when a spill lands in a member set the restriction leaves empty, rather than route to an ineligible upstream. Correct compliance behavior.

**What to do:** None — self-heals per request. If unexpected, review the member set's membership tags against the restrict's required tags.

<a id="lane-hard-down"></a>
### BUSBAR-5026 — Lane hard-down (breaker trip) — RETIRED *(retired)*

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `lane-hard-down`

RETIRED. Nothing emits this code: it came from the boot lane store's single-cell hard-down, which no serving path records into. A definitive auth/billing failure on the native egress walk trips the member hard-down in every member set and reports BUSBAR-5039.

**What to do:** Nothing emits this code. See BUSBAR-5039.

<a id="usage-tap-decode-failed"></a>
### BUSBAR-5029 — Usage tap: read_response failed to decode a same-protocol 2xx body — RETIRED *(retired)*

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `usage-tap-decode-failed`

RETIRED. Nothing emits this code: busbar reads no response body itself. The plane serving the request reads its own usage; usage it could not read it states as unread, and busbar audits the unit `plane-usage-unread` (BUSBAR-5046) and bills only the usage the plane stated.

**What to do:** Nothing emits this code. See BUSBAR-5046 and the plane's own log lines.

<a id="metrics-recorder-install-failed"></a>
### BUSBAR-5032 — Metrics recorder install failed; /metrics will be empty

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `metrics-recorder-install-failed`

The host's metrics recorder failed to install at boot, so the /metrics endpoint will be empty for the life of the process. busbar continues serving proxy traffic, but is blind to metrics.

**What to do:** Investigate the boot error (often a duplicate recorder install or a conflicting exporter). Restart busbar after resolving it; /metrics stays empty until then.

<a id="metrics-maintenance-thread-spawn-failed"></a>
### BUSBAR-5033 — Could not spawn the metrics maintenance thread (histograms aggregate on insertion; other observations drain on scrape)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `metrics-maintenance-thread-spawn-failed`

busbar could not spawn the metrics maintenance (drain) thread at boot. Recorder histograms now aggregate each sample on insertion, so their sample queues stay bounded with no drain, and the other buffered metric observations drain only when /metrics is scraped instead of on a timer. Metrics are still correct but may lag between scrapes.

**What to do:** Investigate the thread-spawn failure (typically OS thread/resource exhaustion). Metrics remain available on scrape; restart after resolving the resource limit for timely draining.

<a id="metrics-scrape-list-keys-failed"></a>
### BUSBAR-5034 — Metrics scrape: failed to list virtual keys (per-key gauges skipped)

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `metrics-scrape-list-keys-failed`

A /metrics scrape could not list virtual keys from the governance store (a transient store hiccup), so it skips the per-key spend/token gauges for this scrape. Other gauges still refresh.

**What to do:** None — self-heals on the next scrape once the store responds. Sustained failures indicate a governance-store problem worth investigating.

<a id="metrics-key-gauge-limit-exceeded"></a>
### BUSBAR-5035 — Metrics scrape: virtual-key count exceeds the per-key gauge limit (truncating)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `metrics-key-gauge-limit-exceeded`

The number of virtual keys exceeds the per-key gauge limit (the metrics export instance's `key_gauge_limit` setting), so busbar emits gauges for only the first `limit` keys to bound the exposition's cardinality and scrape-path DB load. Some keys have no per-key series. Warned once until the count drops back under the limit.

**What to do:** Raise the metrics export instance's `key_gauge_limit` setting if you need per-key series for all keys and can afford the cardinality, or reduce the number of active virtual keys. Aggregate group gauges are unaffected.

<a id="metrics-scrape-key-usage-read-failed"></a>
### BUSBAR-5036 — Metrics scrape: usage read failed; skipping key

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `metrics-scrape-key-usage-read-failed`

During a /metrics scrape, reading one virtual key's usage from the store failed, so busbar skips that key's gauges for this scrape and continues with the rest. Per-key, per-scrape.

**What to do:** None — self-heals on the next scrape. A high volume across keys points to a governance-store problem.

<a id="metrics-scrape-group-ledger-read-failed"></a>
### BUSBAR-5037 — Metrics scrape: group ledger read failed; skipping bucket

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `metrics-scrape-group-ledger-read-failed`

During a /metrics scrape, reading a group budget bucket's ledger from the store failed, so busbar skips that bucket's gauges for this scrape and continues. Per-bucket, per-scrape.

**What to do:** None — self-heals on the next scrape. Sustained failures indicate a governance-store problem.

<a id="plane-breaker-tripped"></a>
### BUSBAR-5038 — Plane breaker tripped (upstream target failing; dispatches fast-fail)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-breaker-tripped`

Reserved diagnostic for a plane target circuit-breaker trip. Currently unemitted by `busbar-engine`: lane breaker state is shared per lane (`LaneStats`) and updated atomically without logging this code when a lane opens after reaching `consecutive_n` failures.

**What to do:** Monitor `/stats` (`breaker_state`, `cooldown_remaining_s`, `streak`) and `busbar_lane_state` / `busbar_breaker_trips_total` metrics to detect and investigate failing upstream lanes.

<a id="plane-breaker-hard-down"></a>
### BUSBAR-5039 — Plane breaker tripped hard-down (definitive auth/billing failure; sticky cooldown)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-breaker-hard-down`

Reserved diagnostic for a hard-down auth/billing breaker trip. Currently unemitted by `busbar-engine`: `401` and `403` served responses leave the lane neutral (`leave_lane_neutral`) rather than arming a sticky hard-down cooldown, and breaker state is shared per lane rather than per member set.

**What to do:** Check upstream responses and provider credentials/billing directly if callers receive `401` or `403` errors; this code is not emitted in the current engine.

<a id="lane-hard-down-all-cells"></a>
### BUSBAR-5040 — Lane hard-down across all cells (sticky cooldown; recovers via half-open probe)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `lane-hard-down-all-cells`

Reserved diagnostic for an all-cells hard-down trip. Currently unemitted by `busbar-engine`: lane breaker state is already shared per lane (`LaneStats`), and `401`/`403` served responses do not arm a sticky hard-down cooldown.

**What to do:** Monitor `/stats` and `busbar_lane_state` / `busbar_breaker_trips_total` metrics to inspect lane health; this code is not emitted in the current engine.

<a id="breaker-unexpected-state-classify"></a>
### BUSBAR-5041 — Unexpected breaker state on classify (fail-safe: deny admission) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `breaker-unexpected-state-classify`

RETIRED. Nothing emits this code. It reported a breaker classify path that read an invalid cell state and denied admission rather than panic.

**What to do:** Nothing emits this code. The one breaker keeps its cell state behind a lock and answers an unreachable encoding silently, with the same fail-safe result.

<a id="breaker-unexpected-state-probe"></a>
### BUSBAR-5042 — Unexpected breaker state on probe acquisition (fail-safe: refuse) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `breaker-unexpected-state-probe`

RETIRED. Nothing emits this code. It reported a breaker probe acquisition that read an invalid cell state and refused the probe rather than panic.

**What to do:** Nothing emits this code. The one breaker keeps its cell state behind a lock and answers an unreachable encoding silently, with the same fail-safe result.

<a id="breaker-unexpected-state-read"></a>
### BUSBAR-5043 — Unexpected breaker state on state read (reporting Closed) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `breaker-unexpected-state-read`

RETIRED. Nothing emits this code. It reported a breaker state read that found an invalid encoding and reported Closed rather than panic.

**What to do:** Nothing emits this code. The one breaker keeps its cell state behind a lock and answers an unreachable encoding silently, with the same fail-safe result.

<a id="breaker-unexpected-state-record-failure"></a>
### BUSBAR-5044 — Unexpected breaker state in record_failure (no-op) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `breaker-unexpected-state-record-failure`

RETIRED. Nothing emits this code. It reported a breaker failure-recording path that read an invalid cell state and did nothing rather than panic.

**What to do:** Nothing emits this code. The one breaker keeps its cell state behind a lock and answers an unreachable encoding silently, with the same fail-safe result.

<a id="metadata-protection-disabled"></a>
### BUSBAR-5045 — Cloud-metadata SSRF protection DISABLED (allow_all_metadata is set) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `metadata-protection-disabled`

RETIRED. Nothing emits this code: 1.6.0 refuses `security.allow_all_metadata` at startup (BUSBAR-3136), and cloud metadata is refused for every outbound connection, so the guard can no longer be disabled.

**What to do:** Nothing emits this code. See BUSBAR-3136.

<a id="plane-usage-unread"></a>
### BUSBAR-5046 — Provider usage not read (a unit settled without billing its final stated usage)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-usage-unread`

A unit the provider answered settled without billing its final stated usage; `reason` names the ReasonCode that ended it (deadline, drain/reload, unpriced, over-budget, far cut, body cap, plane fault, destination unreachable, client gone before fold). The unit's ledger line bills the last usage report busbar accepted, and its terminal checkpoint record carries the same `unread` reason. Emitted once per affected unit, with an audit row under the same slug.

**What to do:** Reconcile the line against the provider's usage report: the provider may have charged more than the line bills.

<a id="egress-tls-verification-failed"></a>
### BUSBAR-5047 — An outbound TLS connection failed verification

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `egress-tls-verification-failed`

The far end's certificate or key did not verify: unknown issuer, wrong host name, expired, or a key that is not the pinned one. Each refused handshake writes this line and exactly one durable `egress.tls_verification_failed` audit record, whose resource is `dest:<host:port>:trigger=<word>:matched=<entries>:anchors=<fingerprints>:suppressed=<n>`: the dialled host, the trigger (`pin_mismatch`, `name_mismatch`, `unknown_issuer` or `other`), the `outbound.tls.destinations` entries that matched (`-` for none), the fingerprints of the operator anchors in force (`roots` for none), and the repeats held since the previous record. The line carries the same fields and the reason (at most 256 characters, control and bidi characters escaped). Both are limited to one a minute per host and trigger, and every BUSBAR-5047 and BUSBAR-5051 record together to one budget of 1024 a minute; every repeat held is counted and stated on its host's next record as `suppressed=<n>`, and what no host's own record states (the count a host holds once its minute is over, or at shutdown, and the records the budget refused) is written in one `dest:*` summary record with `suppressed=<n>` and `over_budget=<n>`. Neither carries the certificate body, the peer's key or any part of the caller's request. A protocol fault, a dropped connection or an alert from the far end writes neither. Certificate verification is required by default. An instance may explicitly accept `unverified_tls` through a valid `insecure_transport` block (BUSBAR-3162 and BUSBAR-3163); that acceptance applies only to its own connections.

**What to do:** List the CA that issued the server's certificate under `outbound.tls.destinations` for that host (or `trust_anchors` for a corporate root), fix the server's certificate, or update the pin.

<a id="egress-tls-anchor-expired-withdrawn"></a>
### BUSBAR-5048 — An expired trust anchor was withdrawn

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `egress-tls-anchor-expired-withdrawn`

The hourly trust-store sweep found an operator trust anchor past its notAfter and withdrew it from new connections (audited as `egress.tls_anchor_withdrawn`). A dial whose matching destination entry has no anchor left is refused. Connections already open are unaffected.

**What to do:** Rotate the CA, list the new one, and restart.

<a id="egress-tls-anchor-file-changed"></a>
### BUSBAR-5049 — A trust anchor file changed; restart to apply

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `egress-tls-anchor-file-changed`

The hourly trust-store sweep found that a trust anchor file's contents differ from what busbar loaded at boot (for example cert-manager trust-manager rotated the bundle). The trust store is boot-time, so the change is not applied until restart. Logged once per change and audited as `egress.tls_anchor_file_changed`.

**What to do:** Restart busbar to apply the new anchors (validate first).

<a id="routing-policy-abstained-unpriced"></a>
### BUSBAR-5050 — Routing policy made no choice and no member has a known routing cost

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `routing-policy-abstained-unpriced`

The member set's ordering policy made no choice and no member has a known routing cost; the set uses weighted round-robin. Gates never report this. Warned once per policy and member set until the policy orders that set again.

**What to do:** If the policy ranks by cost, price every member's lane in rate_card; a named hook also needs `signals: [candidate_route_cost]`.

<a id="egress-dial-refused"></a>
### BUSBAR-5051 — An outbound dial was refused

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `egress-dial-refused`

busbar refused an outbound connection: the destination guard refused the host or an address it answered, plaintext was not admitted to it (verdict `plaintext`: not covered by the instance's `insecure_transport: { accept: plaintext }`, even on loopback), or no trust anchor applies (BUSBAR-3140). The line carries the verdict, the class, the host, the owning plugin and need; the line and its `egress.dial_refused` audit record (`dest:<host>:<reason>:suppressed=<n>`) are written at most once a minute per host and reason, within one budget of 1024 BUSBAR-5047 and BUSBAR-5051 records a minute; every repeat held in between is counted and stated on the next as `suppressed=<n>`, and what no host's own record states (the count a host holds once its minute is over, or at shutdown, and the records the budget refused) is written in one `dest:*` summary record with `suppressed=<n>` and `over_budget=<n>`.

**What to do:** For a private registration target, set allow_private on that declared registration. For a provider on a private or loopback address, set the provider's allow_private: true in config.yaml (writing its base_url is not consent). For a plugin instance (an identity provider, secrets service, store, exporter or hook), list the origin it dials in that instance's private_reach: https://host[:port], http:// on loopback only, or tcp://host:port for a database or directory. Use TLS and configure its CA under outbound.tls when needed; metadata and strict OPEN_WEB checks remain enforced.

<a id="egress-local-framer-failed"></a>
### BUSBAR-5052 — The local egress framer failed

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `egress-local-framer-failed`

The engine's local outbound framer could not render the request before any answer. The log identifies the member set, member and framing fault. The request is refused as an internal error without charging member health.

**What to do:** Inspect the framing fault and the named member set and member in the log. Report a reproducible local framing failure with the engine version and request shape, excluding credentials and secret content.

<a id="readiness-no-usable-lanes"></a>
### BUSBAR-5053 — Not ready: no usable lanes

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `readiness-no-usable-lanes`

Every member of every seat this generation published is suppressed by its breaker (an upstream outage the probes or traffic recorded). /healthz answers 503 "no usable lanes", /readyz answers 503 and GET /info readiness names this reason with the time the last usable lane went down (since_ms).

**What to do:** Check the upstreams' availability; readiness returns once a half-open probe succeeds on any lane.

## 6xxx — Plugins

<a id="plugins-fetch-reload-miss"></a>
### BUSBAR-6001 — plugins.fetch missed on reload

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugins-fetch-reload-miss`

A plugin fetch missed during reload. The fetch miss is a warning. A failed download leaves any existing artifact in place. If the artifact was absent, the failed download does not supply it.

**What to do:** Check the plugin source (registry/URL) and any configured pin for the named artifact, then retry the reload.

<a id="plugin-skipped-trust-policy"></a>
### BUSBAR-6002 — Plugin present but NOT loaded (skipped by trust policy)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugin-skipped-trust-policy`

A plugin artifact is present in the plugins directory but was NOT loaded because the configured trust policy skipped it (unsigned, an untrusted publisher, or a failed signature/floor check), or because `plugins.trust.fips_strict: true` refused a non-FIPS or unattested artifact under a FIPS backend (reason codes `external_crypto` and `crypto_unattested`). By default a FIPS build runs with `fips_strict: true`, and unverified or known non-FIPS plugins are skipped here; when `fips_strict: false` is set, it admits the plugins `plugins.trust` permits and logs BUSBAR-6022 for any not verified as FIPS-compliant. Emitted once per skipped plugin at boot.

**What to do:** If the plugin should load under standard trust rules, sign it with a trusted publisher key or add that publisher to `plugins.trust` (the log names the plugin, file, and reason). Under `fips_strict: true` (`external_crypto` or `crypto_unattested`), install busbar's FIPS-attested release of the plugin or set `plugins.trust.fips_strict: false` to load with BUSBAR-6022 compliance callouts. If the skip is intended, remove the artifact from the directory to silence the notice.

<a id="plugin-loaded-unverified"></a>
### BUSBAR-6003 — Plugin loaded UNVERIFIED (permitted by an explicit plugins.trust opt-in)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugin-loaded-unverified`

A plugin was loaded even though its signature is UNVERIFIED — its code is running unauthenticated, permitted only because an explicit `plugins.trust` opt-in (`allow_untrusted`) let it through. Security-relevant: unverified plugin code runs in-process with busbar's privileges. Emitted once per such plugin at boot.

**What to do:** Prefer a signed artifact from a trusted publisher and remove the `plugins.trust` opt-in once you no longer need it. If running unverified is a deliberate, understood choice (e.g. a locally-built plugin), the opt-in is what keeps it explicit.

<a id="plugins-dir-fingerprint-failed"></a>
### BUSBAR-6004 — Cannot fingerprint the plugins dir (bypassing the catalog cache)

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `plugins-dir-fingerprint-failed`

A real I/O error (not a missing directory) meant the plugins directory could not be fingerprinted, so its content-hash freshness signal cannot be trusted and busbar bypasses the catalog cache for this read, falling through to the real scan. Self-healing: it clears once the directory is readable. Warned once on entry to the failing state; recurrence logs at debug.

**What to do:** Investigate the plugins directory's readability (permissions, a stale/hung mount). The catalog read still works via the direct scan; the cache re-engages once the directory fingerprints cleanly again.

<a id="plugin-catalog-scan-gate-timeout"></a>
### BUSBAR-6005 — Plugin catalog scan gate not acquired within the wait bound (retryable 503)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugin-catalog-scan-gate-timeout`

A plugin catalog scan could not acquire the scan gate within its bounded wait, which signals a PRIOR scan is not returning — typically a stale or hung plugins_dir mount. busbar answers with a retryable Unavailable (503) rather than hang this request behind the wedged scan.

**What to do:** Investigate the plugins_dir mount — a hung scan usually means the directory's filesystem is stalled (e.g. an unresponsive network mount). Resolve the mount; the gate frees once the prior scan returns or is unwedged.

<a id="plugin-catalog-blocking-task-failed"></a>
### BUSBAR-6006 — Plugin catalog blocking task failed to join (fail-soft to the compiled-in row) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugin-catalog-blocking-task-failed`

RETIRED. Nothing emits this code: the admin plugin catalog no longer fails soft to a compiled-in row. Its scan runs on a blocking worker under the scan gate, and a worker that fails to join answers the read with a 500 and reports as BUSBAR-1007 (operation `plugins.list`).

**What to do:** Nothing emits this code. See BUSBAR-1007.

<a id="plugin-rollback-pin-persist-failed"></a>
### BUSBAR-6007 — Plugin rollback could not persist the version pin (nothing swapped, fail-closed)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugin-rollback-pin-persist-failed`

A plugin rollback tried to persist the lowered version pin to the config overlay and the write failed, so busbar FAILS CLOSED and swaps nothing — the running engine still serves the current plugin. Persisting the pin is the whole point of the rollback: a swallowed failure would swap the live engine while disk still carried the rolled-forward state, so a restart would silently re-upgrade.

**What to do:** Investigate the config overlay's writability (the log names the plugin). Fix the overlay path/permissions and re-issue the rollback; nothing was changed, so it is safe to retry.

<a id="plugin-rollback-revert-failed"></a>
### BUSBAR-6008 — Plugin rollback rebuild failed AND reverting the version pin failed (disk out of sync)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugin-rollback-revert-failed`

A plugin rollback's rebuild failed AFTER the lowered pin was persisted, and the compensating revert of that pin ALSO failed, so disk now carries the rolled-forward pin while the running engine still serves the prior plugin. A restart would honor the stale on-disk pin and contradict the running engine. Loud because disk and the live engine now disagree.

**What to do:** Fix the config overlay so the version pin matches the plugin the running engine serves BEFORE restarting (the log names the plugin and both errors). Until then a restart would come up in a state the running engine rejected.

<a id="cli-validate-plugin-preflight-failed"></a>
### BUSBAR-6009 — --validate plugin pre-flight failed (structure, trust, conflict, or store resolution)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `cli-validate-plugin-preflight-failed`

`busbar --validate` ran the same plugin pre-flight boot runs — consistency, trust-policy resolution, the three-phase scan of every tarball (structural → trust → conflict), and store resolution — and it FAILED. Because this is the boot pipeline (manifest-only, no dlopen), the same plugin set would fail the plugin half of boot.

**What to do:** Fix the reported plugin problem: a malformed manifest, a signature/trust-policy rejection, an ABI-floor or version-floor violation, a name/alias conflict, or a `store.module` that names no installed store plugin (the published binary bundles the memory store; durable store backends are external plugins of kind `store`, selected by their installed name). Re-run `--validate` until it reports `ok`.

<a id="cli-list-plugins-trust-invalid"></a>
### BUSBAR-6010 — --list-plugins could not build a trust policy (plugins.trust is invalid)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `cli-list-plugins-trust-invalid`

`busbar --list-plugins` could not compile a trust policy from the `plugins.trust` block (e.g. an unparsable trust anchor or a malformed policy), so it cannot compute per-tarball signature verdicts and exits non-zero. The running gateway would reject this same `plugins.trust` at boot.

**What to do:** Fix the `plugins.trust` block (the logged error names the problem), then re-run `--list-plugins` or `--validate`.

<a id="plugin-firstparty-floor-unreadable"></a>
### BUSBAR-6011 — First-party anti-downgrade floor unreadable (booting with NO first-party floor) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugin-firstparty-floor-unreadable`

RETIRED. Nothing emits this code: the automatic first-party anti-downgrade floor belongs to the configured Store, keyed by host and canonical plugin name, and busbar never reads or writes a `plugin-highwater.json` file, even with `BUSBAR_DATA_DIR` set, so there is no file that can be unreadable.

**What to do:** Nothing emits this code. A durable Store keeps the first-party floor across restarts; an ephemeral memory Store loses it on restart.

<a id="plugin-firstparty-floor-unwritable"></a>
### BUSBAR-6012 — First-party anti-downgrade floor could not be persisted (it will not survive a restart) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugin-firstparty-floor-unwritable`

RETIRED. Nothing emits this code: busbar raises the automatic first-party anti-downgrade floor atomically in the configured Store, never in the data directory, so there is no file write that can fail.

**What to do:** Nothing emits this code. A durable Store keeps the first-party floor across restarts; an ephemeral memory Store loses it on restart.

<a id="plugin-text-cut"></a>
### BUSBAR-6013 — Plugin-supplied text exceeded its cap and was cut

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugin-text-cut`

A plugin or hook sent text longer than its documented cap: a hook reject message, a metric help, label, unit or label value, or a plugin diagnostic message or field. busbar kept the first `cap` sanitised characters exactly as 1.5.5 did, with nothing appended (for a reject whose kept text is all whitespace, clients see the default reject message instead). This warning fires once per plugin and field for the life of the process; `busbar_plugin_text_cut_total{plugin,field}` counts over-cap values received in plugin and hook replies (counted at parse, including values in metrics later refused).

**What to do:** Shorten the named plugin's text for the named field to within the cap; the log gives the cap and the text's length after sanitising (control and format characters removed).

<a id="plugin-call-refused-abi-rule"></a>
### BUSBAR-6014 — A plugin call was refused by an ABI rule

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugin-call-refused-abi-rule`

A plane's JUDGE intent named the operator-infrastructure egress class (2). That class belongs to a target the operator configured, never to a host a plane names, so the plane JUDGE refuses it: the session is cut as the plane's fault, before any lookup and with no verdict returned. Content-named hosts are judged in the default, provider, open-web or loopback-allowed class. The same code covers the offered-name rule: a TLS name a plugin offers that is not the dialled host is refused. Each plane JUDGE refusal is logged.

**What to do:** Fix the plane to judge a destination it names in the default or open-web class, never in the operator-infrastructure class. For a plugin, upgrade it to a release built against busbar 1.6.0, or report it to its author.

<a id="plugin-uses-deprecated-abi-value"></a>
### BUSBAR-6015 — A plugin requested the retired UPGRADE_VERIFY_OFF flag (refused) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugin-uses-deprecated-abi-value`

RETIRED. Nothing emits this code: the 1.6.0 plugin ABI has no `UPGRADE_VERIFY_OFF` flag, so a plugin cannot ask to turn off certificate verification on a connection upgrade at all. Transport security is core-held: verified TLS by default, with any deliberate exception in the instance's `insecure_transport` policy. A plugin that declares a retired ABI value is refused at load (BUSBAR-6017), and a call the ABI does not allow is refused (BUSBAR-6014).

**What to do:** Nothing emits this code. See BUSBAR-6017 and BUSBAR-6014.

<a id="plugin-declares-retired-abi-value"></a>
### BUSBAR-6017 — A plugin declares a retired ABI value

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `plugin-declares-retired-abi-value`

A plugin declared an operator-infrastructure need over a framed transport that names no config-declared target (`target_from`), a shape the 1.6.0 ABI retired. The operator-infrastructure class is a property of a target the operator configured, never a plugin's choice. The need is refused, naming the transport; the first refusal per instance is logged and audited.

**What to do:** Upgrade the plugin to a release built against busbar 1.6.0. A plugin author declares `target_from` on an operator-infrastructure need.

<a id="plugin-error-codes-refused"></a>
### BUSBAR-6018 — A plugin's error-number declaration was refused; it runs without error codes — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugin-error-codes-refused`

RETIRED. Nothing emits this code: a refused error-number declaration is no longer reported.

**What to do:** Nothing emits this code.

<a id="plugin-error-number-undeclared"></a>
### BUSBAR-6019 — A plugin reported an error number it did not declare

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugin-error-number-undeclared`

A plugin failed a call or wrote a log line with an error number that is not in its D_ERRORS declaration (or declared none), or above 9999. Core kept the plugin's text and wrote no `BUSBAR-<plugin>-NNNN` code for it. This warning fires once per instance; the instance keeps serving.

**What to do:** Report the plugin to its author with the logged `number`: the plugin's docs/diagnostics.json and its declared numbers disagree (its C-ERRORS conformance case catches this in its own CI).

<a id="plugin-settled-host-refused"></a>
### BUSBAR-6020 — A plugin's settled configuration names a host, port or origin the operator did not write

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `plugin-settled-host-refused`

A plugin instance's open answered a settled configuration (the bag busbar writes back to config.yaml) that names a host, at the JSON pointer shown, which the instance's own settings do not write. The settled bag becomes the operator's bag on the next start, where a host it names grants the instance private reach, so a plugin could grant itself reach to an address the operator never chose. Nothing is written back and the instance does not open. A conversion may rewrite the operator's own host, for example join a host and a port setting into one URL; it may not introduce a host.

**What to do:** Write the host the instance must reach in its own settings, or report the plugin to its author with the instance name and the pointer shown: its settled configuration introduced a host.

<a id="hook-rewrite-undeclared-key"></a>
### BUSBAR-6021 — A hook's rewrite named a key its plane does not accept; it was refused before the plane

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `hook-rewrite-undeclared-key`

A hook granted `prompt: rw` answered a rewrite that is not one JSON object, or whose top-level keys are not all ones the receiving plane declares rewritable. busbar never hands such a rewrite to the plane: an undeclared key (an old key the plane no longer reads included) would otherwise be ignored while the rest applied. The rewrite is the hook's failure: its fallbacks are heard, then its `on_error` decides (`reject` refuses the request with 503; any other keeps the original request). The hook's record says it failed and modified nothing. busbar logs this code with the hook's name, never the rewrite, once per hook until one of its rewrites is accepted again; `busbar_hook_rewrite_refused_total` counts every refusal.

**What to do:** Fix the hook so its rewrite carries only the keys the plane's conversation document uses (see the plane's documentation), or upgrade a plane that does not yet declare the keys it accepts. A plane that declares none takes no rewrite.

<a id="plugin-fips-noncompliant"></a>
### BUSBAR-6022 — Plugin loaded under FIPS without verified FIPS compliance

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugin-fips-noncompliant`

The busbar engine is running with a FIPS-validated crypto backend and loaded a plugin classified as `known_non_fips` (a store or native plugin built with non-FIPS client authentication or cryptography) or `unverified` (a third-party plugin, unsigned artifact, or first-party release without a matching FIPS gate attestation). Under `plugins.trust.fips_strict: false` (a FIPS build defaults to `true` and refuses it), the engine loads the plugin with this compliance callout in boot logs, `--validate`, `/api/v1/admin/info`, `/api/v1/admin/plugins`, and a `plugin.fips.non_compliant` audit record so operators can review the boundary.

**What to do:** If strict FIPS-only enforcement is required, set `plugins.trust.fips_strict: true` to refuse non-FIPS and unverified plugins, or replace the artifact with a FIPS-attested busbar release.

## 7xxx — Plane protocols

<a id="stateful-plane-ephemeral-store"></a>
### BUSBAR-7030 — Stateful plane on the in-memory store — plane task state is lost on restart

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `stateful-plane-ephemeral-store`

busbar resolved the in-memory (ephemeral) store while a STATEFUL plane is configured — a plane subject (a registration or a group of them). Such planes carry per-task state that lives only in RAM with this store, so it is DROPPED on restart: a task that was mid-flight when the process restarts will break on its next request. Stateless planes are deliberately NOT warned — a restart costs them nothing, so warning there would be noise. This is a WARN, not a boot refusal: a durable store is opt-in and RAM is the convenience default.

**What to do:** Configure a durable store plugin so plane task state survives a restart. No action is needed if losing in-flight task state on restart is acceptable for this deployment.

<a id="proto-auth-invalid-header-bytes"></a>
### BUSBAR-7087 — Egress credential has invalid header bytes (auth header omitted) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `proto-auth-invalid-header-bytes`

RETIRED. Nothing emits this code: an egress bearer credential is presented by the header auth plugin, which reports a credential with bytes invalid in a header value under its own `BUSBAR-<plugin>-NNNN` code (the plugin raised this core number before 1.6.0).

**What to do:** Nothing emits this code. Look up the plugin code in the log line on the plugin's own diagnostics page.

<a id="plane-task-row-unreadable"></a>
### BUSBAR-7089 — Persisted plane task row could not be read back (not resumable) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-task-row-unreadable`

RETIRED. Nothing emits this code: the engine keeps no plane task store.

**What to do:** Nothing emits this code.

<a id="plane-ssrf-callback-at-store"></a>
### BUSBAR-7090 — SSRF-refused push callback reached the task store (dropped) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-ssrf-callback-at-store`

RETIRED. Nothing emits this code: the engine keeps no plane task store.

**What to do:** Nothing emits this code.

<a id="approval-ledger-unreachable-refused"></a>
### BUSBAR-7091 — Spent-approval ledger unreachable — redemption refused — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `approval-ledger-unreachable-refused`

RETIRED. Nothing emits this code. It reported an approval redemption refused because the shared spent-approval ledger could not be reached.

**What to do:** Nothing emits this code.

<a id="plane-calllog-empty-chain"></a>
### BUSBAR-7092 — Durable plane call log enumerates a principal with NO records — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-calllog-empty-chain`

RETIRED. Nothing emits this code. It reported a durable plane call log that named a principal but produced no records for it.

**What to do:** Nothing emits this code. The per-call log is a plane's declared chained record kind, appended and resumed by the host's generic journal; a chain that does not verify from its stored tail is BUSBAR-2048.

<a id="plane-calllog-write-failed"></a>
### BUSBAR-7093 — Durable plane per-call record could not be written (evidence lost) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-calllog-write-failed`

RETIRED. Nothing emits this code. It reported a durable plane per-call record that could not be written while the call was still served.

**What to do:** Nothing emits this code. The per-call log is a plane's declared chained record kind, appended and resumed by the host's generic journal; a chain that does not verify from its stored tail is BUSBAR-2048.

<a id="plane-demotion-write-failed"></a>
### BUSBAR-7094 — Durable plane demotion record could not be written — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-demotion-write-failed`

RETIRED. Nothing emits this code: a plane's quarantine of a counterparty is written to the Store before it applies, and a write that fails refuses the decision to the plane, so nothing is ever demoted only in the current process.

**What to do:** Nothing emits this code. A refused decision names the Store failure to the plane; restore the Store's write path.

<a id="plane-demotion-clear-failed"></a>
### BUSBAR-7095 — Durable plane demotion record could not be cleared — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-demotion-clear-failed`

RETIRED. Nothing emits this code: clearing a plane's quarantine of a counterparty is written to the Store before it applies, and a write that fails refuses the decision to the plane, so a cleared quarantine never reappears after a restart.

**What to do:** Nothing emits this code. A refused decision names the Store failure to the plane; restore the Store's write path.

<a id="plane-demotions-unread"></a>
### BUSBAR-7096 — Durable plane demotion records could not be read at boot

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-demotions-unread`

The durable plane demotion records or the operator's trust verdicts could NOT be read when a plane instance was admitted, so the instance was refused rather than re-open an upstream this deployment demoted or stand over a revoke it cannot see. Usually a durable store-read outage.

**What to do:** Restore the durable governance store's read path and restart so persisted demotions are re-applied before a listener binds.

<a id="trust-verify-refused-on-drift"></a>
### BUSBAR-7097 — Verify-on-call refused a call because the upstream's advertised surface drifted — RETIRED *(retired)*

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `trust-verify-refused-on-drift`

RETIRED. Nothing emits this code: the verify-on-call gate that refused a drifted call is deleted (Q128 p8#3); a registration whose upstream drifted is demoted by the trust book.

**What to do:** Nothing emits this code.

<a id="trust-verify-unreachable"></a>
### BUSBAR-7098 — Verify-on-call could not reach an upstream to re-verify, and refused fail-closed — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `trust-verify-unreachable`

RETIRED. Nothing emits this code: the verify-on-call gate that re-fetched a stale observation is deleted (Q128 p8#3).

**What to do:** Nothing emits this code.

<a id="plane-task-abandon-unrecorded"></a>
### BUSBAR-7099 — Abandoned plane task could not be transitioned to canceled (durable store write failed) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-task-abandon-unrecorded`

RETIRED. Nothing emits this code: the engine keeps no plane task store.

**What to do:** Nothing emits this code.

<a id="plane-record-kind-reserved"></a>
### BUSBAR-7106 — A plane declares a record kind the kernel keeps its own records under (the plane is refused)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-record-kind-reserved`

A plane's Statement declares a record kind that the kernel keeps its own records under (`ticket`, where a minted ticket's record is kept). A plane's declared kind names the rows its retention rule governs, so admitting it would let that plane purge the kernel's records under its own rule. busbar refuses the plane instance at its admit, so the boot (or the reload) that would open it fails, naming the instance and the kind. Nothing of the instance is registered.

**What to do:** Use a plane build that does not declare a kernel record kind: rename the plane's record kind (it is the plugin author's word, in its Statement's record kinds) and rebuild. There is no configuration override; the kernel's kinds are never shared.

<a id="plane-record-write-kernel-kind"></a>
### BUSBAR-7107 — An admin plane record write named a kernel record kind (the write is refused)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-record-write-kernel-kind`

`POST /api/v1/admin/plane-record-write` named a record kind the kernel keeps its own records under (`audit`, `usage_residual`, `demotion`, `trust_decision` or `ticket`). A plane may declare one of these (for example `demotion`), but the rows under it are the kernel's own, for example its durable demotion record of a quarantined upstream, and no write made in a plane's name may alter them. busbar answers `403 forbidden` naming the kind, writes nothing, and seals the refusal on the administrative audit ring as `rejected`.

**What to do:** Do not write kernel records through the plane record verb. To lift a quarantine, approve the counterparty with `POST /api/v1/admin/trust/approve`, which clears its durable demotion. Write a plane's own records under a kind that is not the kernel's.

<a id="plane-judge-unavailable"></a>
### BUSBAR-7108 — A plane's destination judge is not installed (every JUDGE answers internal)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-judge-unavailable`

A plane asked core to judge a destination (the JUDGE intent) and the process has no destination judge installed, so core answered `DEST_INTERNAL` (fail closed) for it, and every later JUDGE answers the same until a judge is installed. The plane never learns an address, and a plane that dials nothing is unaffected. busbar logs this once per process.

**What to do:** Install the destination judge the process builds at boot (the egress guard that backs plane JUDGE), then restart. Until then a plane that depends on JUDGE refuses the destinations it would have judged.

<a id="plane-usage-undeclared"></a>
### BUSBAR-7110 — A plane reported usage for a class it never declared (the usage is dropped)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-usage-undeclared`

A plane instance reported USAGE (or an expected or observed count) under a billable class its Statement does not declare (`D_USAGE_CLASS`). busbar drops the count: nothing is checkpointed or billed for it, and the unit's other classes are unaffected. Each drop is audited as `plane_usage_undeclared` (verdict `degraded`) under the request's principal, naming the unit and the class.

**What to do:** Fix the plane to report only classes it declares, or declare the class in the plane's Statement and rebuild it. Until then the dropped usage is not billed.

<a id="plane-usage-rounded"></a>
### BUSBAR-7111 — A plane reported usage with a scale past micro-units (the quantity is rounded)

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `plane-usage-rounded`

A plane instance reported USAGE with a scale above 6. The ledger counts in micro-units, so busbar rounded the quantity half-even to six decimal places before checkpointing or billing it. Each rounding is audited as `plane_usage_rounded` (verdict `degraded`) under the request's principal, naming the unit and the class.

**What to do:** None needed for a plane that reports at most nine decimal places and tolerates micro-unit rounding. If the rounding matters, have the plane report in a coarser unit so the quantity fits six decimal places.

<a id="readiness-plane-not-open"></a>
### BUSBAR-7112 — Not ready: a configured plane is not open

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `readiness-plane-not-open`

A plane configured in this generation has a door slot whose facing did not answer, so it serves nothing. /readyz answers 503 and GET /info readiness names this reason with the time the plane's door was first refused (since_ms), kept across reloads while it stays refused.

**What to do:** Read the plane's own diagnostic for why its door did not open, fix it and reload.

<a id="plane-nest-cross-claim"></a>
### BUSBAR-7113 — A plane nested into a route another plane instance claims (the nest is refused)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-nest-cross-claim`

Plane isolation is enforced: a unit may nest only into routes its own plane instance claims. A nest whose selected route is claimed by another plane instance, with no operator `child_dispatch` grant naming that route, is refused before anything runs, opens money or reserves input, whatever that route's auth class. Each refusal is audited as `nest_refused` (verdict `refused`) under the parent's principal, naming the parent unit, the asking and the selected instance.

**What to do:** If the plane is meant to call another plane's route, the operator grants it explicitly with a hook `child_dispatch` grant naming that plane, operation and target. Otherwise fix the plane to nest only into its own routes.

<a id="plane-judge-rate-limited"></a>
### BUSBAR-7114 — A plane instance is past its JUDGE lookup rate (lookups past it are refused)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-judge-rate-limited`

A plane instance asked core to judge destinations that need a name lookup (the JUDGE intent with `JUDGE_RESOLVE`) faster than its allowance: 64 lookups a second per plane instance, in bursts of 128. The lookup is not made: core answers `DEST_UNRESOLVABLE`, counts the refusal, audits it as `plane_judge_rate_limited` at most once a minute per plane instance (the row names the instance and states the refusals held since the last row, never the destination), and the plane's other work is unaffected. A judgement the name alone decides needs no lookup and costs none of the allowance. This bound sits on top of the limit on lookups in flight at once. busbar logs this once per process; later refusals log at debug.

**What to do:** Fix the plane to judge fewer names, or to remember an answer instead of asking again for the same destination. A plane that stays inside 64 lookups a second never sees this.

<a id="plane-retired-word"></a>
### BUSBAR-7115 — A plane stated a word the plugin interface retired (its answer is refused)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-retired-word`

A plane stated a record number or a value the plugin interface retired in 1.6.0 (the host-signing intent and its answer, the usage-observation intents and their answers, the selected-session attempt and estimate records and their fact bits, or a usage source estimated or floor). A retired number is never read as what it once meant. An answer stating one is refused as a plane fault, the plane sees only that generic fault, and nothing in the answer takes effect; a describe stating one is refused at load and the plane does not open. busbar logs this code with the instance or image name and the retired word, never the answer's bytes; for answers, on each instance's first refusal and on each power of two of that instance's count after it, with the count. `busbar_plane_retired_word_refusals_total` counts every refused answer of this code and of BUSBAR-7116.

**What to do:** Rebuild the plane against this release's plugin interface. A plane that signed with the host key, kept usage-observation custody, stated attempt usage or prepared estimates, or stated estimated or floor usage now states usage it read (reported), marks usage it could not read with the usage-unread record, and states a long run's final usage once with the run-usage record.

<a id="plane-run-lifetime-invalid"></a>
### BUSBAR-7116 — A plane opened work without a valid run lifetime (its answer is refused)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plane-run-lifetime-invalid`

A plane's WORK_OPEN stated no run lifetime, a lifetime of 0, or one past core's maximum of 30 days (2,592,000 seconds). Every run a plane opens states how long the provider keeps it, because the run's billing ceiling follows it; core never borrows a number of its own. The answer is refused as a plane fault and nothing in it takes effect: no work is opened and nothing is dispatched. busbar logs this code with the instance name on each instance's first coded refusal and on each power of two of that instance's count after it, with the count; `busbar_plane_retired_word_refusals_total` counts the refused answer.

**What to do:** Rebuild the plane against this release's plugin interface: its WORK_OPEN states the provider's retention of the run in whole seconds, from 1 second to 30 days.

<a id="run-statement-refused"></a>
### BUSBAR-7117 — A plane's final-usage statement for a run was refused (nothing is billed for it)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `run-statement-refused`

A plane stated a run's final usage (RUN_USAGE) and core did not take it. Every miss is one outcome, whatever the cause: the request has no verified principal (anonymous, delegated or none), the run is unknown, belongs to another instance or another principal, is settled or has expired, or the build does not take run statements at all. Nothing is billed, settled or written for it, and the plane is told nothing of which. busbar counts each refused statement per plane instance and logs this code with the instance name at most once a minute per instance, with the count of statements it held; the log never carries the run text.

**What to do:** None if it is rare. A plane states a run's final usage once, with the reference its own WORK_OPEN answered, on a request whose caller is the principal that opened the run, while the run is live. Repeated refusals mean the plane states runs it did not open, states them for the wrong caller or twice, or states them after they settled: check the plane's run bookkeeping. On a build that does not take run statements, every one is refused by design.

<a id="push-url-on-data-unit"></a>
### BUSBAR-7120 — A data unit's plane stated a push with its own address (the session is refused)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `push-url-on-data-unit`

A push that names its own address, method or headers is driven only on a verified caller's unit. A data unit (a public callback among them) may push only to a held target a verified caller set, naming its reference and task (DATA-PUSH-HELD-TARGET). Core refused the plane's answer and dropped the session; nothing was delivered.

**What to do:** Update the plane: a callback it serves pushes to the held target (PUSH_TARGET at the caller's set, then the held PUSH). The caller's address and credential stay in core's custody.

<a id="push-held-ref-refused"></a>
### BUSBAR-7121 — A held push named a target reference this node does not hold (refused)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `push-held-ref-refused`

A data unit's held push named a reference that is unknown here, expired, malformed or another instance's; all are answered alike, so a reference cannot be probed. A reference another node set only minutes ago may not be learned yet (the cold path reloads held targets every 30 seconds): the plane answers it as retryable. Reported at most once a minute per instance, with the count of repeats.

**What to do:** None if it is rare. Repeated refusals mean a caller or a public callback presents references that were never set or have expired: check the plane's push configuration lifecycle.

<a id="push-held-task-mismatch"></a>
### BUSBAR-7122 — A held push named a task its target was not set for (refused)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `push-held-task-mismatch`

A data unit's held push named a held target's reference with another task than the one the verified caller set it for. Nothing is delivered. Reported at most once a minute per instance, with the count of repeats.

**What to do:** Investigate the plane: a reference and its task travel together. A mismatch from an outside caller is a probe and is refused.

<a id="push-held-over-bound"></a>
### BUSBAR-7123 — A push target or held push is over its bound (refused)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `push-held-over-bound`

A SET would hold more live push targets than a subject (64) or an instance (4096) may, or a held push exceeded its reference's rate (60 a minute), its body cap (64 KiB) or its target's waiting bodies. Nothing more is taken until the bound frees. Reported at most once a minute per instance, with the count of repeats.

**What to do:** None if it is rare. A flood on one reference is a replayed callback token: rotate the caller's push configuration.

<a id="push-target-not-standing"></a>
### BUSBAR-7124 — A push target's subject has no standing (refused, or its targets removed)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `push-target-not-standing`

A SET came from a caller without a verified, standing subject, or a held target's subject was revoked, disabled or erased: it delivers nothing and every target it set is removed (one audit row each). Reported at most once a minute per instance, with the count of repeats.

**What to do:** None: a subject that no longer stands has no deliveries. If it should stand, restore its key and have the caller set its push configuration again.

<a id="push-target-refused"></a>
### BUSBAR-7125 — A push target could not be set (its address, records or custody refused it)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `push-target-refused`

A verified caller's SET named an address core does not deliver to (not https, with userinfo, or refused by the destination guard), malformed records or a zero expiry, or the node could not keep it (no signing key to seal the credential under, or the store did not take it). Nothing is held. Reported at most once a minute per instance, with the count of repeats.

**What to do:** Use an https address without userinfo that the destination rules allow. Without auth.signing_key no push target can be held: set it on every node that shares the store.

## 8xxx — Governance & cost

<a id="revocation-resync-outstanding"></a>
### BUSBAR-8001 — Revocation denylist re-sync still outstanding from an earlier window

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `revocation-resync-outstanding`

A revocation-denylist re-sync launched in an earlier window has not returned — the governance store has not answered for at least a full sync window — so busbar keeps serving the last-known revocations and does not start a second overlapping read. A peer's revoke may not be visible on this node until the store recovers. The CAS bound rate-limits this warning to once per window.

**What to do:** Investigate the governance store's health and latency. Revocations already known stay enforced (fail-closed); the risk is a NEW revoke made elsewhere not yet reaching this node. Re-sync resumes automatically once the store answers.

<a id="revocation-resync-failed"></a>
### BUSBAR-8002 — Revocation denylist re-sync failed (keeping the previously-known revocations)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `revocation-resync-failed`

A revocation-denylist re-sync read from the governance store returned an error, so busbar keeps the previously-known revocations in place (fail-closed: a store blip never widens access) and leaves the set marked stale so the next window retries. A peer's revoke may not be visible on this node until a later sync succeeds.

**What to do:** Investigate the governance store — a transient error self-heals on the next window's retry; sustained failures mean the store is unreachable and cross-node revocations are not propagating.

<a id="governance-key-reserved-namespace-collision"></a>
### BUSBAR-8003 — Refused to synthesize a governance key (principal id collides with a reserved namespace)

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `governance-key-reserved-namespace-collision`

A principal id (attacker-influenceable at the IdP) starts with a reserved ledger-bucket prefix (`group:` or `vk_`), which would alias a group's or a real virtual key's ledger and rate bucket. busbar fails closed and synthesizes NO key for that principal rather than mint a colliding bucket. This is a per-request, caller-side signal, not an operator problem, so it is emitted at debug.

**What to do:** None — self-heals; the principal is correctly refused data-plane access. If a legitimate identity is being rejected, its IdP subject must be reshaped to avoid the reserved `group:` and `vk_` prefixes.

<a id="limit-window-unrecognized"></a>
### BUSBAR-8004 — Unrecognized limit window (enforcing as all-time 'total')

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `limit-window-unrecognized`

A limit's window word was not recognized — it can only arise from a corrupt or foreign store row, since config parse rejects unknown windows. busbar fails SAFE and enforces the limit as the all-time ('total') window, the tightest enforcement, never wider, and surfaces the value so the corruption is visible instead of silent.

**What to do:** Inspect the governance store row for the named window value — it was written by something other than a validated config load. Enforcement is safe (all-time) in the meantime; correct the row so the intended window applies.

<a id="refresh-self-inconsistent-binding"></a>
### BUSBAR-8005 — Self-serve refresh left an inconsistent binding (tombstone AND rollback both failed) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `refresh-self-inconsistent-binding`

RETIRED. Nothing emits this code: a self-serve key refresh no longer tombstones the prior binding and rolls back on failure as two steps. It writes the new binding over the prior one under the subject's claim in one Store commit, so a failure leaves the prior binding as it was and the subject never holds two live bindings.

**What to do:** Nothing emits this code. A failed refresh is answered to the caller as an error.

<a id="refresh-self-cache-refresh-failed"></a>
### BUSBAR-8006 — Self-serve refresh: cache reconcile failed after tombstoning the prior binding — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `refresh-self-cache-refresh-failed`

RETIRED. Nothing emits this code: a self-serve key refresh publishes the identity commit it made to the in-memory caches directly; there is no follow-up cache reconcile round-trip that can fail.

**What to do:** Nothing emits this code.

<a id="accrual-group-missing"></a>
### BUSBAR-8007 — Group missing at accrual (tokens ledgered to the key bucket only)

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `accrual-group-missing`

A group referenced by a key was gone by the time usage was accrued (the group was deleted between admission and accrual), so busbar degrades to ledgering the tokens on the key's own bucket only rather than lose them. The request was already admitted and served; nothing is lost. This is a per-request, self-degrading path, so it is emitted at debug.

**What to do:** None — self-heals; tokens are preserved on the key bucket. Frequent occurrence for one key means a group is being deleted out from under active keys; reconcile the key's group assignment.

<a id="metering-flush-partial-failure"></a>
### BUSBAR-8008 — Metering flush: some keys failed to persist this tick (retained for retry) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `metering-flush-partial-failure`

RETIRED. Nothing emits this code: metering rows are committed by the cold-path batch, in the same candidate as the audit lines that carry them; there is no separate metering flush that can partly fail.

**What to do:** Nothing emits this code. See BUSBAR-2060.

<a id="delete-key-cache-reconcile-failed"></a>
### BUSBAR-8009 — delete_key: tombstone committed and key evicted, but cache reconcile failed — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `delete-key-cache-reconcile-failed`

RETIRED. Nothing emits this code: an admin key deletion publishes the identity commit it made and evicts the key from the in-memory caches directly; there is no follow-up full cache reconcile round-trip that can fail.

**What to do:** Nothing emits this code.

<a id="rotate-key-cache-reconcile-failed"></a>
### BUSBAR-8010 — rotate_key: new generation committed, but cache reconcile failed (new secret not returned) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `rotate-key-cache-reconcile-failed`

RETIRED. Nothing emits this code: an admin key rotation publishes the identity commit it made and mints the new secret from that commit; there is no follow-up cache reconcile that can fail and lose the secret.

**What to do:** Nothing emits this code.

<a id="budget-flush-partial-failure"></a>
### BUSBAR-8011 — Budget flush: some buckets failed to persist this tick (re-marked dirty for retry) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `budget-flush-partial-failure`

RETIRED. Nothing emits this code: budget counts are committed by the cold-path batch as each node's own rows, in the same candidate as the audit lines that carry them; there is no separate budget flush that can partly fail.

**What to do:** Nothing emits this code. See BUSBAR-2060.

<a id="safe-mode-overlay-quarantined"></a>
### BUSBAR-8012 — CONFIG ONLY: config overlay not merged (running on base config alone)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `safe-mode-overlay-quarantined`

busbar was booted with `--config-only`, so the persisted config overlay (API-registered hooks) was NOT merged and busbar is running on the operator-owned base config.yaml/providers.yaml alone. This is the intentional escape hatch for an applied hook that harms traffic and re-applies itself every boot. The overlay in the Store is untouched, not deleted. `GET /api/v1/admin/info` lists an `overlay_ignored` entry under `warnings`.

**What to do:** Operator-requested state. Repair or remove the offending overlay entry, then boot WITHOUT `--config-only`. An admin reload, apply or config write in this process re-merges the Store overlay and persists to it.

<a id="provider-api-key-unresolved"></a>
### BUSBAR-8013 — Provider api_key did not resolve (degraded to an empty key) — RETIRED, see BUSBAR-8020 *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `provider-api-key-unresolved`

RETIRED. A provider's `api_key` secret reference did not resolve at boot, so busbar degraded that provider to an empty key and started the lane anyway. 1.6.0 removed that degrade: an `api_key` that does not resolve now REFUSES BOOT (BUSBAR-8020), and an upstream that genuinely takes no credential is declared with `api_key: none`.

**What to do:** Nothing emits this code. See BUSBAR-8020.

<a id="open-relay-no-auth"></a>
### BUSBAR-8014 — auth.chain is empty — OPEN RELAY (every request admitted unauthenticated)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `open-relay-no-auth`

The auth chain admits callers that present no credential (`auth: { chain: [anonymous] }`, the operator's explicit open-relay acknowledgement), so every data-plane request is admitted unauthenticated — an OPEN RELAY forwarding anyone's traffic on your upstream credentials. That line is emitted at ERROR (not warn, which an error-only log filter would suppress) and unconditionally on stderr so the state cannot be masked by log configuration. When `auth.role_bindings.anonymous` also holds `allow_caller_credential` (the 1.5.5 passthrough recipe the upgrade carries over), a second line under this code, at WARN and on stderr, says that any caller that can reach the listener may send its own upstream key through a passthrough member set, unidentified; it is said at every boot and on every configuration apply whose configuration holds that grant. A configuration with no `auth:` block is refused with this code instead of booting: busbar never runs an open relay by omission, and the 1.5.5 upgrade writes no `auth:` block for you (it reports the missing block as an action item with the same remedy). Acceptable only for local development.

**What to do:** Add `auth: { chain: [anonymous] }` explicitly to run an open relay, naming under `auth.role_bindings.anonymous` what such a caller may reach (bannered at every boot and audited as `open_relay` in `node.boot`), or configure a chain (`auth: { chain: [keys] }` with virtual keys minted through the admin API, and/or an auth plugin) before exposing busbar to any untrusted network. This is the same open-relay condition as BUSBAR-4004, surfaced at boot. To let only identified callers bring their own provider key, remove `allow_caller_credential` from `anonymous` and grant it on their role binding or on their key (`allow_caller_credential` on `POST /keys` or `PATCH /keys/{id}`).

<a id="store-secret-ref-unresolved"></a>
### BUSBAR-8015 — Store settings hold a secret reference that does not resolve here

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `store-secret-ref-unresolved`

A governance-store `settings` value holds a secret reference that does not resolve on this boot. busbar warns rather than fails, because the store is restart-to-apply and staging a ref whose secret the orchestrator mounts on the next deploy is a legitimate workflow. But if the secret is still absent at the next restart, THAT restart will fail in resolve_settings before serving.

**What to do:** Ensure the named store secret reference resolves before the next restart. If you are staging it for an upcoming deploy, no action now; otherwise fix the reference so the next restart does not die resolving it.

<a id="governance-store-ephemeral"></a>
### BUSBAR-8016 — Governance store is in-memory (ephemeral) — state resets on restart

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `governance-store-ephemeral`

busbar selected the in-memory (ephemeral) governance store, so virtual keys, groups' usage, and ledgers live only in RAM and are LOST on restart. This is the default when no durable store plugin is configured — fine for a trial or local development, but not for anything that must retain keys or spend across restarts. Admin-API config changes are held in the same RAM: live ones apply until restart; restart-only ones (including creating or replacing an exporter) are refused, because the restart would discard them.

**What to do:** Configure a durable governance store plugin for persistence if keys, usage, or budgets must survive a restart. No action is needed for ephemeral/dev use. To change a restart-only setting or add an exporter, edit config.yaml and restart.

<a id="durable-keys-inert"></a>
### BUSBAR-8017 — Durable keys are inert (keys exist but `keys` is not in the running auth chain)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `durable-keys-inert`

A durable governance store holds virtual keys, but the running auth chain does not include the `keys` verifier, so those keys enforce nothing — every request bypasses key-based governance. Emitted at ERROR (not warn, which an error-only log filter would suppress) and unconditionally on stderr, the same pattern as the open-relay banner, so the inert state cannot be masked by log configuration.

**What to do:** Add `keys` to `auth.chain` so the durable keys actually gate traffic, or remove the keys if key-based governance is not intended. Until then, minted keys are dead weight.

<a id="group-usage-read-failed"></a>
### BUSBAR-8018 — Group usage read failed (could not derive a bucket's usage from the governance store)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `group-usage-read-failed`

An admin group `/usage` read could not derive a bucket's usage from the governance store (a store read error while computing enforcement-matched spend), so the request returns 500 rather than a partial or understated usage view. No governance state is mutated; the read simply could not complete for the named group/bucket.

**What to do:** Investigate the governance store's health for the logged group and bucket (reachability, the underlying store error). The condition is a read-path fault; usage reads recover once the store answers.

<a id="metering-pending-overflow-coalesced"></a>
### BUSBAR-8019 — Metering accumulator at cap: a cell was coalesced into an overflow sentinel

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `metering-pending-overflow-coalesced`

The write-behind metering accumulator (pending_metering) reached its cap while a NEW (key_id, bucket, lane, provider) cell arrived — a sustained governance-store outage with diverse keys/lanes, where every flush re-queues the failed cells while new ones keep arriving. Rather than grow without bound OR silently drop billable usage, busbar COALESCES the arriving cell's counts into a per-bucket overflow sentinel: the day's token and request TOTALS are preserved, only their per-key/lane/provider ATTRIBUTION is collapsed. Each coalesce also increments busbar_metering_pending_coalesced_total. The metering flush pass emits the warning, at most once per minute, naming how many cells were coalesced since the previous line and the bucket of the latest; the counter carries the running total. If the metering flush is not running, no line is logged and only the counter moves.

**What to do:** Restore the governance store — the accumulator overflows only under a sustained write outage. Usage is not lost (totals are retained under the overflow sentinel key), but once the store recovers the retained deltas flush and normal per-key attribution resumes. A steadily climbing coalesced counter means the outage has outlasted the cap.

<a id="provider-api-key-unresolvable"></a>
### BUSBAR-8020 — Provider api_key did not resolve (boot refuses)

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `provider-api-key-unresolvable`

A provider's `api_key` secret reference could not be resolved — an unset environment variable, a missing file, a value or file that is empty or whitespace-only, an unknown module, or a secret plugin that failed — so busbar refuses to start. It does not fall back to an empty credential: that lane could never authenticate, would report healthy, would be skipped by the health prober (no key, no probe), and would answer every request routed to it with a 401 from the upstream. The diagnostic names the provider and the secret module (`secret module '<module>'`), never the value.

**What to do:** Fix the reference so it resolves (set the variable, mount the file, install and trust the secret plugin), or — if this upstream genuinely takes NO credential, such as a local inference server — declare that explicitly with `api_key: none`, which starts the lane with no credential and sends no auth header. `--validate` reports the same refusal before you deploy.

<a id="entitlement-undeclared-scope-kind"></a>
### BUSBAR-8021 — An entitlement check named a scope kind its plane did not declare

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `entitlement-undeclared-scope-kind`

A plane asked whether the unit's principal is entitled to a target whose scope kind is not among the scope kinds the plane's tail declares. The kernel denies access without consulting the principal's grants.

**What to do:** Declare the scope kind in the plane's tail, or correct the target the plane asks about.

<a id="meter-class-undeclared"></a>
### BUSBAR-8022 — A unit reported a usage class its plane never declared (the line is refused, not billed) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `meter-class-undeclared`

RETIRED. Nothing emits this code: a plane's usage under a class its Statement does not declare never reaches the unit's line. It is dropped where the plane reports it, audited, and reported as BUSBAR-7110.

**What to do:** Nothing emits this code. See BUSBAR-7110.

<a id="credential-at-rest-unopenable"></a>
### BUSBAR-8023 — A stored recoverable credential opens under neither at-rest key (it does not authenticate)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `credential-at-rest-unopenable`

A recoverable credential (a signed-request secret) is stored sealed under an at-rest key whose kid does not match the key derived from auth.signing_key on this node, or its row was altered. It answers as an unknown credential: requests signed with it are refused. The refusal is audited once per kid.

**What to do:** Give every node that shares the store the same auth.signing_key, and reload. Rotating auth.signing_key retires the credentials sealed under the old one: re-mint them.

<a id="credential-at-rest-rewrap-pending"></a>
### BUSBAR-8024 — Recoverable credentials are not yet re-sealed under the current at-rest key

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `credential-at-rest-rewrap-pending`

A boot or reload re-seals every stored recoverable credential stored in the clear before 1.6.0 under the key derived from auth.signing_key. Some rows were not re-sealed on this pass: another node held their claim, the store keeps no claims, or the store refused the write. They still authenticate. When it is the boot's pass that did not complete, over a store that holds no plain refusal record and no sealed state, the node also says that it keeps accepting recoverable credentials stored in the clear until its next boot. The same code reports the plain refusal record in the store's at-rest marker: a record that could not be read (plain is refused for that boot or reload, and nothing is recorded), a record that could not be written (the node refuses plain anyway, and a later boot records it), and a store over which a keyed node ran before but that holds no record (plain is refused from then on, and the record is written; see BUSBAR-8039).

**What to do:** A later boot or reload re-seals them (no further warning). If it persists on a single node, check that the store supports single-use claims and accepts credential writes.

<a id="credential-at-rest-legacy-plain"></a>
### BUSBAR-8025 — A recoverable credential written before 1.6.0 is stored in the clear

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `credential-at-rest-legacy-plain`

A recoverable credential (a signed-request secret) minted by 1.5.5 is stored as v1:plain. It still authenticates. A boot or reload with auth.signing_key configured re-seals it under the key derived from it. Once a keyed boot re-seal pass has completed over the store (recorded in the store's at-rest marker, so it holds across restarts and reloads), or the store holds state a keyed node sealed, a row found stored in the clear is refused instead (BUSBAR-8039).

**What to do:** Configure auth.signing_key and reload; the row is re-sealed and no longer stored in the clear.

<a id="upstream-credential-refresh-failed"></a>
### BUSBAR-8026 — A plane member's upstream credential could not be refreshed

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `upstream-credential-refresh-failed`

busbar renews each plane member's upstream_credential off the request path, at half its lease_ttl_ms (at most every five minutes). A renewal failed: the source could not be read (cause resolve: unavailable, internal fault, an empty or non-text value), or the value changed and the auth plugin refused the new one (cause reopen, at ERROR). The value already held is still presented until its lease ends, and the renewal is retried with a jittered backoff. Reported on the first failure, then at most once a minute per member (also after the lease has ended); members on the same source within that minute are counted in its others field. Each report is audited as upstream_credential.refresh, degraded. A member whose lease ends meanwhile has its hops refused (BUSBAR-8027).

**What to do:** Check the source the reference field names (the file, the environment variable or the secret module) and the error field. For cause reopen, the value at the source is one the auth plugin cannot present (for example a header value with illegal characters): correct it at the source. The next successful refresh logs that it refreshed again and is audited as applied.

<a id="upstream-credential-lapsed"></a>
### BUSBAR-8027 — A plane member's upstream credential lapsed or was revoked at its source

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `upstream-credential-lapsed`

A plane member's upstream credential is no longer presented, so every hop on the member is refused (credential_unavailable). Cause lease-expired: its lease_ttl_ms ran out with no successful refresh (reported when the lease ends, whether or not a hop arrives). Cause revoked-at-source: the source answered not-found or permission-denied twice, one second apart, so busbar dropped the credential at once instead of riding out an outage. Reported once per lapse and audited as upstream_credential.refresh, rejected. Refreshes continue; the first that succeeds presents the credential again. The same cause revoked-at-source applies to a plugin instance's secret: when a reference the plugin reads through its secret handle is answered not-found or permission-denied twice, one second apart, the held value is dropped (it stays masked in the plugin's logs), the plugin's next read is refused, and each dropped value is audited as its own plugin.credential.revoke row, rejected (several values dropped in one poll are several rows), naming the instance and the source module, never the value; the first unconfirmed answer before it stays BUSBAR-8028, audited plugin.credential.rotate, degraded.

**What to do:** For revoked-at-source, this is expected after deleting the secret or removing busbar's access to it; restore it to resume. For lease-expired, see the BUSBAR-8026 lines for the member: they name the source and the error. A longer lease_ttl_ms rides out longer outages; a shorter one revokes faster.

<a id="plugin-credential-rotation-failed"></a>
### BUSBAR-8028 — A plugin's rotated credential could not be applied

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugin-credential-rotation-failed`

busbar re-reads every secret reference a running plugin instance has resolved through its secret handles every 30 seconds (a value with a lease renews at its lease end instead). When the source answers different bytes (a rotated token file, for example a workload-identity token), the instance's next request takes the new value with no reload, and the value it replaced stays masked in its logs. This failed: the reference could not be re-read (cause unresolvable): a transient read failure, or the first not-found or permission-denied answer, which is not yet confirmed (a second such answer, one second later, drops the value and is BUSBAR-8027). The running instance keeps the value it holds and the change is retried on the next poll. Reported at most once a minute per instance and audited as plugin.credential.rotate, degraded; an applied change, and the first good poll after a failure, are audited as applied.

**What to do:** Check the reference and the error field: the source (the file, the variable or the backend) could not be read. Fix it at the source. If the old material expires first, the plugin's own calls fail until the new material is read.

<a id="plugin-tick-failed"></a>
### BUSBAR-8029 — A plugin instance's scheduled tick failed — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `plugin-tick-failed`

RETIRED. Nothing emits this code: busbar drives no scheduled tick for a secret or auth plugin instance, so there is no tick that can fail and be retried. A plugin that refreshes its own credential reports its failures in its own log lines, under its own `BUSBAR-<plugin>-NNNN` codes.

**What to do:** Nothing emits this code. Check the plugin's own log lines for the instance named.

<a id="governed-admission-paused"></a>
### BUSBAR-8030 — Governed admission paused (the gateway is draining)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `governed-admission-paused`

New governed requests are refused with a 503 because the gateway is shutting down (cause=drain, reason drain, retry on another instance). Running requests and streams are never refused, and every refusal is audited on its unit. Logged once, when the drain closes governed admission.

**What to do:** Route traffic to another instance until this one restarts.

<a id="unit-flush-batch-reduced"></a>
### BUSBAR-8031 — A unit checkpoint flush batch was refused whole; smaller batches were used — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `unit-flush-batch-reduced`

RETIRED. Nothing emits this code: the unit checkpoint and recovery custody pipeline was removed before 1.6.0 shipped; a finished unit's money rides the cold-path batch beside its audit line, which splits a large tick into consecutive appends by the store's declared bound.

**What to do:** Nothing emits this code. See BUSBAR-2060.

<a id="fleet-cap-bucket-refused"></a>
### BUSBAR-8032 — A fleet cap bucket is refused for this window (pre-release record or invalid unit list)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `fleet-cap-bucket-refused`

Admissions on this fleet cap bucket are REFUSED until the window ends; the cap is never skipped. Either its stored record was written by a pre-release 1.6.0 build and this release cannot read it (the same pre-release store BUSBAR-9029 describes), or the cap's unit list is invalid: it names a unit twice or names an impossible unit name (Error::UnitList). The refusal is reported once per bucket and window; no spend is dropped and none is charged twice.

**What to do:** For a pre-release record, follow the remedy of BUSBAR-9029: start this release on a fresh store, or start the pre-release build that wrote the store, let it settle its units and stop it gracefully, then start this release. For an invalid unit list, correct the fleet cap's unit list in the configuration (list each unit once, using real unit names) and reload; admissions on the bucket resume when the window ends or the cap is corrected.

<a id="ledger-total-below-zero"></a>
### BUSBAR-8033 — A ledger total read below zero — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `ledger-total-below-zero`

RETIRED. Nothing emits this code: 1.6.0 never reads a ledger total below zero. A node's per-node ledger row is never written below zero, and a stored row below zero is refused as a corrupt per-node ledger row, so no sum of them reads below zero.

**What to do:** Nothing emits this code.

<a id="money-result-refused"></a>
### BUSBAR-8034 — A money step at a unit's end was refused and its money was not carried

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `money-result-refused`

A money step at the end of a governed unit (a native ordinary terminal transfer, a startup-cancel refund or a boot flush) answered an error. Its money was NOT carried: nothing was charged or refunded by that step, the unit stays installed and the step is retried. Every refusal is counted in busbar_money_results_refused_total{site}, labelled by the site that made the step, and the log line names the site and the unit.

**What to do:** The log line names the site and the unit. A single refusal is retried and needs no action. A sustained rate of busbar_money_results_refused_total means the store or the ledger refuses the write: see the store's own diagnostics.

<a id="run-receipt-refused"></a>
### BUSBAR-8035 — A run's stated usage was refused and nothing was billed by it

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `run-receipt-refused`

A run's stated usage, binding or close was refused and nothing was billed by it. The cause is one of: no billing binding for the run id (Unbound: the run was not opened through this gateway, or its binding is gone); a second binding naming another payer (Rebound); a different final for a run that already has a receipt (Restated: the digest of run id, class and count differs); a final that arrived after the run was closed unread at its ceiling and the 10-minute margin (a late final); a final its binding cannot bill (Unstatable: another payer, a payer bucket with no window, or no pricing version); a stored run row that does not decode (Corrupt); or a run row the money candidate refused alone (Unwritable). Each refusal is counted, and the log line names the run instance and reference and the cause.

**What to do:** The log line names the run (instance and reference) and the cause. A single Unbound, Rebound or Restated refusal needs no action; a repeated one means the plane reports a run it did not open, or states two different finals for one run: fix the plane. Unstatable or Corrupt means the payer or the stored row needs inspection. Unwritable and a late final are bills not written for a run already served: the line carries the cells, the deltas and the pricing version; enter them as a usage correction. Run receipts a terminal money writer still holds at shutdown are reported as BUSBAR-8036, not here.

<a id="money-tail-refused"></a>
### BUSBAR-8036 — One unit's money tail was refused and its money was not billed

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `money-tail-refused`

The money writer did not bill one unit's money tail, for one of two reasons. It refused the tail on its own: the store keeps refusing it alone while it commits the writer's bare watermark in between (a busy store, a store at capacity or one that refuses everything never refuses a tail: the money is kept and sent again), its counts or the node's total with it leave the exact range, or it carries selected money (never written); every other tail of the batch commits, and the refusal is counted in the money writer's refused tails. Or the writer ended for good (fenced, or refused and paged) while it held the tail: it never writes again and a restart takes a new node id, so no process bills that tail; each tail it held, and the money of each run receipt it held (its owner is never told), is logged once and kept until the process ends. A refused run receipt is reported under its own code. The unit was already served: its money is NOT billed. The log line names the node, the unit, the reason, every cell with its signed delta, and every metering row with its key, day, lane, provider, group, pricing version and counts.

**What to do:** Correct the bill from the log line: apply its cells and deltas to the named buckets, and its metering rows under their pricing version. A single refusal needs nothing more. A refused Running tail (a held session's running report) may already be PARTLY covered by a below-zero repair: the session's end bills a SIGNED remainder against every report it published, the refused one included, so without the refused money a later negative remainder can read that segment below zero, and its once-only below-zero repair (BUSBAR-8037) writes part of the refused money back as a permanent correction row. For example, a running report of +5 is refused alone, the session's end of -12 commits, and the repair writes +2: correct only the remaining +3, not +5. Before correcting such a line, subtract every below-zero repair BUSBAR-8037 reported for the same bucket, window and segment, so the money is never corrected twice. Only a repeated TooLarge refusal means one unit's money exceeds the store's commit bound: raise the store's request limit. An Overflow refusal (a count or total out of the exact range) or a Selected refusal (selected money, never written) is not about size: raise no limit, and report it with the line. For a line logged at a terminal end, act first on the writer's own paged reason; if the line says in_doubt=true, or its reason names reconciliation or a watermark that is not the node's own, the batch may have applied: compare the node's rows before correcting, and never bill it twice.

<a id="ledger-total-read-below-zero"></a>
### BUSBAR-8037 — A ledger segment total read below zero and was read as zero

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `ledger-total-read-below-zero`

One segment of a ledger total (a bucket window's requests, its fee base in one era, or one unit on one lane in one era; or one counter of a metering row) was read below zero: the frozen base plus every node's signed rows plus the corrections summed below zero. That segment reads as zero; every other segment and every whole counter (the sum of its segments) reads as stored. A usage segment is repaired ONCE by a signed correction row (reason "below-zero repair") written on the cold tick by the node whose repair lands, and reported once then. A metering total has no correction rows: it reads as zero for that counter, and every read of it is counted and reported with the day, the metering identity and the deficit.

**What to do:** For a usage segment, nothing to do: the repair is already made; the log line names the bucket, the window, the segment and the deficit. For a metering total, the invoice row of that identity and day reads zero for the counter named: keep the store and the log lines as evidence and report it, since a signed remainder is written under its session's day and this is not expected.

<a id="credential-at-rest-plain-refused"></a>
### BUSBAR-8039 — A recoverable credential stored in the clear was refused (the node's boot re-sealed every legacy row)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `credential-at-rest-plain-refused`

A node with auth.signing_key configured re-seals, at boot, every recoverable credential (a signed-request secret) stored in the clear as v1:plain. Once that boot pass has completed, every legacy row it could re-seal is sealed, so a v1:plain row the node reads afterwards was not there when the pass ran: it is refused and never used, so requests signed with it are refused, and a later re-wrap pass does not re-seal it. Accepting it would let anyone who can write to the store plant a credential the node then honours. The decision is recorded in the store's at-rest marker, so it holds for every node that shares the store, across restarts and reloads. A store with no record over which a keyed node ran before (its credential or keyset rows are sealed) is treated the same, and the record is written; a marker that cannot be read refuses plain for that boot or reload. The same refusal covers the deployment keyset row and the issuer's kept signing key: one found in the clear is refused, never sealed. Every refusal is counted (busbar_credential_at_rest_plain_refused_total); the line names the credential id and kind, once per credential. Only a store that holds no sealed state and no record (one upgraded from 1.5.5) has its legacy rows re-sealed: a node whose boot pass did not complete over such a store (BUSBAR-8024) reads such a row as before until its next boot, and a node with no auth.signing_key keeps plain as its form.

**What to do:** Treat the row as written by someone with write access to the store: find who wrote it, then revoke the credential and mint a new one. A legacy credential left in the clear by a first keyed boot that stopped before its pass completed is refused the same way: revoke it and mint it again. A refused deployment keyset row or issuer signing key: restore the row from a backup (for the issuer, or set issuer.signing_key). Nothing needs configuring: the refusal is intended.

<a id="signing-key-in-use"></a>
### BUSBAR-8040 — auth.signing_key cannot be removed or replaced while state is sealed under it (refused)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `signing-key-in-use`

A configuration (a reload, an admin apply, or a boot) removes auth.signing_key, or replaces it without naming the old key as previous, while the store records that the key in use was installed for sealing (from then on recoverable credentials and the other rows core seals may rest under the at-rest key derived from it). Applying it could leave that state unopenable, so it is refused: on a reload or an admin apply the running configuration and its keys are unchanged, and at boot the node refuses to start rather than serving requests that would each fail. The decision is made once, from one marker row the store keeps, never by reading the sealed rows. The refusal is audited as config.signing_key_refused. Audit cursors alone never cause it.

**What to do:** Rotate instead of removing or replacing: set the new key as auth.signing_key and list the old key first in auth.signing_keys_verify_only, apply it, wait until a node logs 'auth.signing_key rotation complete' (the sealed state is re-sealed under the new key), then remove the old key from auth.signing_keys_verify_only. A store whose state was sealed under a key keeps needing a signing key: it cannot go back to running with none. A lost key has no bypass: state sealed under a lost key cannot be recovered. The node boots again only with that key restored (as auth.signing_key, or first in auth.signing_keys_verify_only to rotate away from it), or over a store that holds no sealed state, which in 1.6.0 means a new, empty store: everything the old store kept starts over. There is no supported way to remove only the sealed rows from a store.

<a id="admin-not-found"></a>
### BUSBAR-8101 — The admin resource named in the request does not exist

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-not-found`

The path names a resource (a key, a group, a hook, an exporter, a plugin) that this deployment does not have, or one that cannot exist in its current mode (a key read with governance disabled). The response's `message` names the missing thing.

**What to do:** List the collection (for example `GET /api/v1/admin/keys`) to find the right name or id, or create the resource first.

<a id="admin-unauthorized"></a>
### BUSBAR-8102 — The admin request carries no valid admin credential

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-unauthorized`

The request reached `/api/v1/admin` without a credential the `admin_auth:` chain accepts: no `Authorization: Bearer` header, an unknown or expired token, or a key that is not an admin credential (`invalid_api_key`).

**What to do:** Send the operator admin credential (or a credential your admin auth plugin accepts) in `Authorization: Bearer <token>`. docs/admin-api.md covers the auth chain.

<a id="admin-method-not-allowed"></a>
### BUSBAR-8103 — The admin path does not take this HTTP method

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-method-not-allowed`

The path exists on the admin surface, but not with the method the request used (for example a `DELETE` on a read-only collection).

**What to do:** Use a method the path documents; the OpenAPI document at /docs/api/ lists every path and method.

<a id="admin-forbidden"></a>
### BUSBAR-8104 — The admin credential's scope does not cover this call

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-forbidden`

The caller authenticated, but its admin scope (read-only, or a role binding's verb list) does not include this operation. The message names the scope that would have sufficed.

**What to do:** Call with a credential whose scope covers the operation, or widen the role binding's `admin_scope` or `verbs`.

<a id="admin-invalid-request"></a>
### BUSBAR-8105 — The admin request is malformed or fails validation

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-invalid-request`

The request body or its parameters are not what the operation takes: a malformed JSON body, an unknown or missing field, a value out of range, or a configuration change that fails the same validation `busbar --validate` runs. The message says which.

**What to do:** Fix the request as the message describes; the OpenAPI document at /docs/api/ gives each operation's schema.

<a id="admin-version-conflict"></a>
### BUSBAR-8106 — The If-Match version is stale

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-version-conflict`

The request's `If-Match` names a version of the resource that is no longer current: someone else changed it after you read it. This is retryable.

**What to do:** Re-read the resource, re-apply your change to the current version, and retry with the new `ETag`.

<a id="admin-conflict"></a>
### BUSBAR-8107 — The admin request contradicts the server's state

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-conflict`

The request cannot apply to the current state and a retry will not change that: governance is disabled, a base-defined hook cannot be removed, a grant is immutable, a duplicate already exists, or an idempotency key is still in flight. The message says which.

**What to do:** Change the request (or the state it depends on) as the message describes; this is not a transient error.

<a id="admin-rate-limited"></a>
### BUSBAR-8108 — The admin mutation rate limit is exhausted

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-rate-limited`

The caller has used its per-minute budget of admin mutations. Reads are not limited.

**What to do:** Wait for the window the `retry-after` header gives (at most a minute) and retry; batch changes where the API allows.

<a id="admin-internal"></a>
### BUSBAR-8109 — The admin call failed inside busbar

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-internal`

An internal failure (a store or plugin error) stopped the admin call. Core admin 500 responses return a generic internal error message without the underlying cause; however, when a plane plugin fails an admin route with a non-503 5xx status (`crates/busbar-engine/src/pipeline.rs`), the `BUSBAR-8109` response includes the plugin's response text in `error.details.text`.

**What to do:** Check `error.details.text` (if present for a plane-handled admin route) and the busbar server log at the time of the call, then retry once the underlying fault is fixed.

<a id="admin-unavailable"></a>
### BUSBAR-8110 — The admin call could not complete within its bound

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-unavailable`

An operation that is normally fast could not start or finish in time (for example the plugin catalog scan), or no administrative surface is mounted on this listener. The call was abandoned rather than left to hang.

**What to do:** Retry after a short wait. If it persists, check the server log and the store's health.

<a id="admin-unpriced-class"></a>
### BUSBAR-8111 — A usage read names a class the rate card does not price

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-unpriced-class`

A usage query asked for a class the rate card in force does not price, so there is no amount to report for it.

**What to do:** Price the class on the plane's rate card, or drop it from the query.

<a id="admin-request-too-large"></a>
### BUSBAR-8112 — The admin request body exceeds the configured limit

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-request-too-large`

The request body is larger than the admin surface accepts.

**What to do:** Send a smaller body (split a bulk change into several requests), or raise the configured admin body limit.

<a id="admin-request-refused"></a>
### BUSBAR-8199 — The admin request was refused

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `admin-request-refused`

The admin surface refused the request for a reason the `error.code` field names. This code covers refusals without a more specific admin code.

**What to do:** Read `error.code` and `error.message` in the response; docs/admin-api.md lists every error code.

## 9xxx — Boot & lifecycle

<a id="boot-audit-restore-read-failed"></a>
### BUSBAR-9001 — Durable audit log could not be read at boot (starting with an empty ring) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `boot-audit-restore-read-failed`

RETIRED. Nothing emits this code: busbar never starts on an empty audit ring. The admin audit is restored from its native Store records at boot, and a Store read that fails there fails the boot with the error, rather than serve without its history. An unreadable record and a broken chain still report as BUSBAR-2047 and BUSBAR-2043.

**What to do:** Nothing emits this code. See BUSBAR-2047 and BUSBAR-2043.

<a id="tls-accept-persistent-failure"></a>
### BUSBAR-9002 — TLS accept loop failing persistently (backing off)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `tls-accept-persistent-failure`

A TLS listener's accept loop is failing persistently — commonly file-descriptor exhaustion — so busbar backs off before retrying rather than spin hot on the error. On unix each of the N data-plane workers runs its own accept loop, so the warning can fire from one worker or from several at once. The warning is already rate-limited by the backoff delay, so each loop fires at a human cadence, not per failed accept.

**What to do:** Investigate the accept failure — most often the process fd limit (raise `ulimit -n` / the systemd `LimitNOFILE`) or a resource leak holding sockets open. Each listener keeps retrying with backoff and recovers on its own once accepts succeed.

<a id="telemetry-slot-table-full"></a>
### BUSBAR-9003 — Telemetry slot table full (further label sets fall back to the metrics macros)

- **Severity:** benign_recurring
- **Since:** 1.6.0
- **Slug:** `telemetry-slot-table-full`

The telemetry bank's pre-registered slot table reached its cap, so further label sets fall back to the ordinary metrics macros instead of a reserved slot — correct, just slower on that path. Warned ONCE per table (a latch), never per registration, so it cannot spam.

**What to do:** None — self-heals; the fallback path is correct. If a deployment legitimately needs more distinct label sets than the slot cap, that cap is a build-time bound; the metrics remain accurate via the fallback in the meantime.

<a id="boot-fatal-error"></a>
### BUSBAR-9007 — Boot refused (fatal misconfiguration or startup error; process exits non-zero)

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `boot-fatal-error`

The binary hit a fatal startup condition — a misconfiguration or other boot-time failure the process cannot serve past — so it printed a single-line reason to stderr and exited non-zero rather than a Rust panic backtrace. The specific reason is printed alongside this code. This is a deliberate refusal, not a crash.

**What to do:** Read the printed reason, fix the underlying config/environment problem, and restart. `busbar --validate` reproduces most boot refusals without binding a listener.

<a id="worker-threads-invalid"></a>
### BUSBAR-9008 — Configured worker-thread count is invalid — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `worker-threads-invalid`

RETIRED. Nothing emits this code. An `advanced.worker_threads` that is not a positive integer is refused when the configuration is read, naming the key. Without it, the engine runs one data worker per CPU core the process may use (its CPU affinity and container CPU limit).

**What to do:** Nothing emits this code. Set `advanced.worker_threads` to a positive integer, or remove it to run one worker per available CPU core.

<a id="shutdown-signal-handler-install-failed"></a>
### BUSBAR-9009 — Shutdown-signal handler not installed (that signal won't trigger graceful drain)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `shutdown-signal-handler-install-failed`

A graceful-shutdown signal handler (SIGINT/ctrl_c, SIGTERM on unix, or CTRL_BREAK/CTRL_CLOSE/CTRL_SHUTDOWN on Windows) failed to register. busbar fails soft — that one branch parks forever so the others still trigger the drain — but a stop delivered ONLY via the failed signal will kill the process without draining in-flight requests.

**What to do:** Investigate the logged registration error (an unusual sandbox or signal-handling environment). Other shutdown signals still drain; if the affected signal is your deployment's stop path, restart in an environment where it can register.

<a id="jemalloc-idle-purge-fallback-unavailable"></a>
### BUSBAR-9010 — jemalloc idle-purge fallback unavailable (idle RSS may not return to the OS) — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `jemalloc-idle-purge-fallback-unavailable`

RETIRED. Nothing emits this code: busbar starts no idle-purge helper thread on any target, so there is no helper that can fail to start. Freed memory is returned under jemalloc's own decay settings.

**What to do:** Nothing emits this code.

<a id="signing-key-generation-failed"></a>
### BUSBAR-9011 — --generate-signing-key could not mint a key (OS entropy source unavailable)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `signing-key-generation-failed`

`busbar --generate-signing-key` could not mint a fresh ed25519 signing secret because the OS entropy source was unavailable, so it printed nothing and exited non-zero. No key was generated and nothing was written.

**What to do:** Retry on a host with a working RNG (`/dev/urandom` / `getrandom`). A persistent failure points at a broken or blocked entropy source in the environment.

<a id="boot-audit-migrate-failed"></a>
### BUSBAR-9012 — Legacy audit table could not be migrated into the durable journal seam at boot — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `boot-audit-migrate-failed`

RETIRED. Nothing emits this code: serving boots do not copy a legacy audit table. A 1.5 deployment's records, audit history included, are converted once by the 1.6 upgrade, which refuses rather than continue on a partial copy.

**What to do:** Nothing emits this code. See docs/migration-1.6.md.

<a id="first-start-waiting"></a>
### BUSBAR-9013 — Waiting on another writer's first start of this dataset (no listener bound yet)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `first-start-waiting`

Another process owns this dataset's first start and has not published it, and its progress rows (birth record, writer row, R0 progress row) changed within the stall window, so this process waits instead of retiring it. It binds no listener while it waits. The line names the owner's writer id, how long ago its progress last changed and when this process takes over if nothing changes. A restart resets the wait.

**What to do:** Let it wait: it is admitted once the owner publishes, or takes over once the owner stops making progress for the window. Do not stop or restart it before the named takeover time; give the supervisor a startup budget of at least 200 + 105 x P seconds (P = conditional-records planes), see docs/operations.md First start with several replicas.

<a id="first-start-takeover"></a>
### BUSBAR-9014 — Took over a stalled first start (the previous owner is retired)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `first-start-takeover`

An unpublished first start of this dataset was owned by another writer whose progress rows stayed byte-for-byte unchanged for the whole stall window (90 s plus 35 s per plane already done), so this process retired that writer and now owns the first start. Logged only when the takeover Register applied. The line names the dataset, the previous and new writer ids, the stall, the window and the observed digest. The previous owner, if still alive, is fenced and fails boot asking for reconciliation.

**What to do:** Find out why the previous owner stopped: it crashed, was killed, or hung past its own deadlines (a plugin READY, an unavailable store). No action is needed for the dataset; this process finishes first start.

<a id="first-start-takeover-unconfirmed"></a>
### BUSBAR-9015 — First-start takeover not confirmed (outcome unknown or refused)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `first-start-takeover-unconfirmed`

This process tried to take over a stalled first start, but the store did not confirm it: either the outcome is unknown (the previous writer may or may not have been retired) or the store refused it with no effect. Nothing claims the takeover happened; boot then refuses with the store admission error that follows this line.

**What to do:** Check the store's health and restart. The next start reads the dataset as it is: it waits on the owner, or takes over at once if the earlier takeover did apply.

<a id="first-start-slow-step"></a>
### BUSBAR-9016 — First start step slower than its budget (waiters may take over)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `first-start-slow-step`

A first-start owner went longer than the step budget (45 s, plus 35 s for a step that runs inside a plane's READY) between two progress writes. Waiting replicas take over after 90 s without progress, so a gap near that window risks retiring a live owner. The line names the step and the gap.

**What to do:** Find what made the step slow (plugin load or open, driver build, the store, an import page) and make it faster. A single replica is not at risk; several replicas sharing the store are.

<a id="first-start-exit-retired"></a>
### BUSBAR-9017 — First start handed over on exit (writer retired)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `first-start-exit-retired`

This process owned an unpublished first start and exited before publishing it (a boot refusal, a signal, or a one-shot command), so it retired its own writer row on the way out. The birth record is unchanged; the next start of this dataset, here or on another replica, takes over at once with no wait.

**What to do:** None for the hand-over. Fix the reason the process exited, which is printed just before this line.

<a id="first-start-exit-retire-failed"></a>
### BUSBAR-9018 — First start not handed over on exit (the next start waits)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `first-start-exit-retire-failed`

This process owned an unpublished first start and exited, but retiring its writer row did not complete within the exit budget (5 s), was refused, or its outcome is unknown. The next start of this dataset waits up to the named window before it takes over, as after a crash.

**What to do:** Check the store's health. Keep the next start running for at least the named window so it can take over; restarting it early resets the wait.

<a id="shutdown-drain-incomplete"></a>
### BUSBAR-9019 — Shutdown drain incomplete (the writer was not retired; exit 75 or 70)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `shutdown-drain-incomplete`

The process stopped serving but did not retire its store writer, and cause says where it stopped: the export producers or their pumps did not quiesce (cause=export_producers); export observations were not confirmed or their retry worker did not stop (cause=export_observations); the final batch was not applied, its driver failed or it reached the deadline, or money tails stayed uncommitted after it or were handed after it (cause=final_flush); the drain budget ran out or a second signal arrived, including while the retirement was still unconfirmed (cause=deadline); requests, governed units or persistence were still unsettled at their cut (cause=undrained); or the store refused the retirement (cause=retire_refused). Nothing in flight was cancelled. The exit status is 75 when every completed request's spend is in durable custody (running streams were cut) and 70 when some completed spend is not; each unsettled item is printed on stderr. The writer stays open until its lease lapses and the next start closes it.

**What to do:** Read the cause and the stderr lists. For cause=deadline on a slow store, raise the drain budget or fix the store's latency. For final_flush, check the store's health: spend the final batch did not apply makes the exit 70. For export_producers or export_observations, check the export sinks the stderr lines name. A 70 exit lists the unpersisted spend as evidence: correct it through the audited admin correction path once the store is back.

<a id="shutdown-spend-unpersisted"></a>
### BUSBAR-9020 — Completed spend not in durable custody at exit (exit 70)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `shutdown-spend-unpersisted`

At a shutdown that could not retire the writer, at least one finished request's spend was not persisted, or its write was still unconfirmed. Each item is printed on stderr with its identity and amounts, as evidence; busbar never imports it on the next start, because an import can double-spend.

**What to do:** Restore the store, then reconcile the listed items through the audited admin correction path. Find why the drain could not persist them (store outage or latency at shutdown).

<a id="shutdown-drain-incomplete-unrecorded"></a>
### BUSBAR-9021 — A closed writer's shutdown.drain_incomplete record could not be queued (retried)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `shutdown-drain-incomplete-unrecorded`

This process closed the store writer of a previous process that never retired (a successor on the same host, a recovery adopter, or the start-up expired-lease pass), but the admin audit queue refused its shutdown.drain_incomplete record: the queue was full or no entropy was available. The record is kept, named here with the writer's epoch, id, node and host, retried every second until it is queued and confirmed, and printed at exit if it is still refused. No later process records this writer.

**What to do:** Check the admin audit store's health: the queue is full because its appends do not complete. The record is retried on its own; if this process exits first, its stderr carries the writer's identity as the only evidence.

<a id="expired-writer-row-invalid"></a>
### BUSBAR-9022 — A writer lease or host assignment row does not decode (never closed)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `expired-writer-row-invalid`

The start-up pass that closes writers whose lease expired at least one lease TTL ago found a writer lease or host assignment row it cannot decode. It never closes or deletes such a row; it reports it once per start with the row's key.

**What to do:** Inspect the named key in the store's node schema. A row written by another program or a damaged store needs operator repair; busbar leaves it in place.

<a id="expired-writer-close-failed"></a>
### BUSBAR-9023 — An expired writer was not closed (the next start retries)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `expired-writer-close-failed`

The start-up pass that closes writers whose lease expired at least one lease TTL ago could not close the named writer, could not delete a closed writer's lease row, or could not scan the node schema, usually because the store did not answer. The writer stays open and the next start of any gateway on this store retries.

**What to do:** Check the store's health. Nothing is lost: the writer is closed, and its shutdown.drain_incomplete record written, by a later start.

<a id="expired-writers-remaining"></a>
### BUSBAR-9024 — More expired writers remain than one start closes (the next start continues)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `expired-writers-remaining`

The start-up pass closes at most 256 expired writers per start, so its cost stays bounded. More remained; the next start of any gateway on this store continues with them.

**What to do:** None if starts continue. Many expired writers point at many processes that did not retire: check why shutdowns are not completing.

<a id="format-migration-waiting"></a>
### BUSBAR-9025 — Waiting on another owner's record-format conversion of this dataset (no listener bound yet)

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `format-migration-waiting`

This dataset's records are being converted to a newer format by another process (the migration owner the manifest names), and the conversion's rows (dataset root, manifest, step cursor, owner's writer row) changed within the stall window, so this process waits; this build has no record-format step and never claims it. It binds no listener while it waits. The line names the owner's writer id, how long ago the conversion last changed and when this process stops waiting if nothing changes. A restart resets the wait.

**What to do:** Let it wait: once the owner publishes the newer format, stops making progress for the window, or the whole wait reaches 180 s (twice the window) while its rows keep changing, this build refuses it (NEWER: run that version) before any write; it never claims or resumes the conversion. A record-format upgrade needs the whole fleet stopped (docs/migration-1.6.md, Shared datasets with a changing core record format): stop any process of the old release that still reaches this store.

<a id="store-restored"></a>
### BUSBAR-9026 — This node is in restore quarantine: the Store was restored and is not yet declared — RETIRED *(retired)*

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `store-restored`

RETIRED. Nothing emits this code: the restore quarantine and its --restore-quarantine flag were removed.

**What to do:** Nothing emits this code.

<a id="readiness-stopping"></a>
### BUSBAR-9027 — Not ready: the process is shutting down

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `readiness-stopping`

/readyz answers 503 and GET /info readiness names this reason from the moment the shutdown began (since_ms). Listeners keep serving running requests until the drain ends; liveness is unaffected.

**What to do:** Route new traffic to another instance until this one restarts.

<a id="readiness-unbound"></a>
### BUSBAR-9028 — Not ready: the root has not bound this process's readiness inputs

- **Severity:** actionable
- **Since:** 1.6.0
- **Slug:** `readiness-unbound`

/readyz answers 503 and GET /info readiness names this reason while the root has not yet bound the durability service the probes read (boot has not finished).

**What to do:** Wait for boot to finish. If it persists, read the boot log for the step that did not complete.

<a id="store-prerelease-custody"></a>
### BUSBAR-9029 — Store holds unsettled spend from a pre-release 1.6.0 build (boot refuses to start)

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `store-prerelease-custody`

At boot the store holds per-unit custody records that only a pre-release 1.6.0 build writes: unit checkpoints of governed requests whose spend was never settled (busbar.unitcp.v1), recovery records of usage, metering or an admin correction whose ledger write was never decided (busbar.recover1), or fleet cap records (busbar.fleetcap1). A fleet cap record of a pre-release format refuses boot the same way. This release commits spend in the audit log's group commit and cannot read or settle those records, and dropping them would lose billed counts, so the boot REFUSES to start. A 1.5.5 store holds none of them, and pre-release stores are not supported. Settled history does not trip this check: a removed checkpoint, a recovery record whose ledger receipt is present, and the ledger's receipts themselves.

**What to do:** Start this release on a fresh store. To keep the store's spend instead, start the pre-release build that wrote it, let it settle its units (resolving any operation it reports as awaiting a verdict) and stop it gracefully, then start this release. This is a deliberate boot refusal, not a crash.

<a id="cli-unrecognized-argument"></a>
### BUSBAR-9101 — The command line names an argument busbar does not know

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `cli-unrecognized-argument`

busbar was started with an argument that is neither a flag it accepts nor the value of one. Nothing ran; the process exited with the usage status (2).

**What to do:** Check the spelling against `busbar --help`. Configuration is not passed on the command line: put settings in config.yaml and point busbar at it with `--config <path>`.

<a id="cli-invalid-arguments"></a>
### BUSBAR-9102 — A command's arguments do not fit together

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `cli-invalid-arguments`

A command-line command (a principal transition) was given arguments it cannot act on: a missing companion flag, a conflicting pair, or a malformed value; or a flag that takes a value (`--config`, `-c`, `--providers`, `--log`, a principal transition flag) was given none, an empty one, or another flag in its place. The text after the code names which. Nothing ran; the process exited with the usage status (2).

**What to do:** Fix the arguments the message names; `busbar --help` lists every command with its flags.

<a id="cli-flag-requires-value"></a>
### BUSBAR-9103 — A command-line flag is missing its value — RETIRED *(retired)*

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `cli-flag-requires-value`

RETIRED. Nothing emits this code: a flag that takes a value and was given none (such as a trailing `--config`) is refused as BUSBAR-9102, whose text names the flags (`configuration path flags require explicit values`, `--log requires a filter value`).

**What to do:** Nothing emits this code. See BUSBAR-9102.

<a id="composition-transport-unprovided"></a>
### BUSBAR-9201 — A plane needs a transport protocol that no installed transport provides

- **Severity:** fatal
- **Since:** 1.6.0
- **Slug:** `composition-transport-unprovided`

A plane serves on a transport protocol (the admin plane serves on `http`, for example). Busbar itself provides no transport: every protocol comes from a plugin of kind `transport`, linked into the build or installed in `plugins.dir` and admitted at boot. No installed or admitted transport provides the protocol the message names, so the plane could never receive a request, and busbar refused to start rather than serve without it. This describes the deployment's installed plugins, not a fault in the binary. Nothing was served; the process exited with status 2.

**What to do:** Install a transport plugin that provides the protocol the message names (a signed plugin of kind `transport` in `plugins.dir`), then restart. `busbar --list-plugins` lists the installed plugins and whether each one was admitted.

