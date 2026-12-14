# Cold record bootstrap

> **1.6.0 status:** `BUSBAR_RECORD_BOOTSTRAP_RECEIPT` and the `record-quota-bootstrap:` host
> entitlement are **not implemented in Busbar 1.6.0** (this document describes the planned cold
> record bootstrap design). Setting `BUSBAR_RECORD_BOOTSTRAP_RECEIPT` has no effect in 1.6.0;
> use `--principal-transition <fresh.json> --transition-action initialize-fresh` (or
> `initialize-fresh-and-serve` for ephemeral stores) to initialize a principal namespace.

A plugin rebuilding durable aggregate metadata may ask the existing service
`Services.entitled(handle, "record-quota-bootstrap:")`. This is a host capability,
reserved before ordinary principal scopes. It is false unless the process operator
has supplied a valid cold-bootstrap receipt for that instance. No plugin ABI changes
or protocol-specific record interpretation are involved.

The supported migration procedure requires a maintenance boundary. Stop **every** old
writer to the selected record namespace, including other nodes, and settle or abort
all of their outstanding backend transactions. Fence those producers for the entire
bootstrap. An unloaded plugin, cancelled request, expired lease, stopped process, or
empty local write queue does **not** prove the remote database has stopped its commands.
The operator explicitly attests both sender and backend quiescence; the host cannot
independently verify those external facts. This is the same trust boundary as operator
recovery attestations. Do not issue a receipt while either fact is unknown.

While that boundary holds:

1. Identify the effective store configuration and the instance label. Capture a stable,
   public identity row from the actual backing database/namespace using its operator
   tooling. Its schema, raw key, and raw value form the store witness. The schema must be
   one of the core record schemas busbar compiles in (`busbar.node.v1`, `busbar.keyset.v1`,
   `busbar.plugin_floor.v1`, `busbar.release_keys_floor.v1`, `busbar.config.overlay.v1`,
   `busbar.principal-transition.v1`, `busbar.usage-recovery-head.v1`); a plugin instance's
   own row, the receipt schema itself, or any other schema is refused, and the value must be
   nonempty. The witness must be present and unique to that store, not an absent row or a
   shared constant. Never use a credential as the witness.
2. Create a private, operator-controlled JSON receipt. The format is below. Use a fresh
   random, nonzero 16-byte epoch (32 lowercase hex digits) for every attempted cold boot. The
   namespace is the hex of
   `u16_be(instance_utf8_length) || instance_utf8`. Obtain `store_config_sha256` by running
   the same binary with the same configuration and providers in inspect mode while the
   boundary holds:

   ```sh
   busbar --config CONFIG --providers PROVIDERS \
     --principal-transition - --transition-action inspect
   ```

   Copy the `store_config_sha256` field of its JSON report into the receipt unchanged. It
   is the SHA-256 of the canonical (recursively key-sorted, compact) JSON of the final
   effective `store` object (module and settings, after configuration resolution), the
   same Store binding the principal-transition procedure uses. Startup recomputes it from
   the configuration it actually attaches and refuses a receipt naming any other value.
   `actor` is at most 256 bytes and `reason` at most 4096, both nonblank.
3. Launch the new process with `BUSBAR_RECORD_BOOTSTRAP_RECEIPT=/absolute/receipt.json`.
   This input is read only during cold startup, after attaching the selected store and
   before admitting planes. Keep the old senders fenced. The host atomically compares
   the exact witness and consumes the epoch in `busbar.record-bootstrap.v1`; unknown,
   refused, replayed, and wrong-store results fail startup without a grant.
4. The intended plugin's normal startup/request path may now initialize its metadata.
   The host binds the grant to its exact loader caller and first admission. Repeated
   callbacks in this generation keep the grant. A hot re-admission or different caller
   identity is refused; this includes otherwise identical instance/plugin names.
5. After the plugin publishes its durable ready metadata, stop this migration process
   normally and remove the receipt environment setting for the next ordinary boot.
   Ready metadata uses the plugin's ordinary durable conditional-write path and needs
   no bootstrap grant. A failed/interrupted bootstrap requires renewed quiescence and
   a **new** receipt epoch on the next cold boot. Never delete/reset quota metadata to
   bypass this procedure.

Example shape (replace every placeholder with measured values):

```json
{
  "version": 1,
  "epoch": "32-lowercase-hex-digits-from-16-random-bytes",
  "instance": "configured-instance-label",
  "namespace_hex": "hex-of-length-prefixed-instance-label",
  "store_config_sha256": "store_config_sha256-copied-from-inspect",
  "store_witness": {
    "schema": "busbar.node.v1",
    "key_hex": "hex-of-existing-identity-key",
    "value_hex": "hex-of-existing-nonempty-identity-value"
  },
  "sender_quiesced": true,
  "backend_quiesced": true,
  "actor": "maintenance-operator",
  "reason": "maintenance reference and evidence of sender/backend settlement"
}
```

The receipt is capped at 16 KiB (16,384 bytes) and rejects unknown JSON fields. Retain the private
receipt and startup log for the maintenance audit. Consumed epochs persist globally
within the selected store, including after crashes, and cannot be reused under another
instance. Plugins cannot declare the receipt schema, and host record purging refuses
it. Restoring a database backup also restores its consumed-receipt history: treat that
as another maintenance operation and issue fresh epochs; never replay old receipt files.

This capability proves authorization for the supported cold procedure. The plugin still
owns the durable initializing gate, exact counter/task predicates, bounded complete
listing, replay handling, and transition to ready. It does not permit an online rebuild
beside old prepared writes, and it does not grant unrelated instances any authority.

## Explicit new ephemeral instance

A genuinely new, exclusively owned ephemeral Store has no preboot namespace in which an
operator can place a witness. Use the existing creation attestation and same-open initializer,
with an explicit selection of the one plugin instance whose records need initialization:

```sh
busbar --config CONFIG --providers PROVIDERS \
  --principal-transition fresh.json --transition-action initialize-fresh-and-serve \
  --fresh-record-bootstrap <plane-instance>
```

`fresh.json` is the creation receipt documented in [principal-transition.md](principal-transition.md).
The actual admitted Store must be ephemeral; creation, exclusivity, sender quiescence and backend
quiescence must be explicitly attested. Neither a Memory module name nor an empty scan proves
freshness. The initializer refuses an existing or pending principal baseline and continues with
the same opened Store. A durable Store must use the ordinary cold receipt procedure above.

The newly committed principal baseline becomes the exact public Store witness for a fresh,
one-use cold-record receipt. Before plane admission, the host consumes it through the same
conditional transaction, Store binding and caller-generation checks as an operator receipt file.
The selected plugin still performs its own normal quota initialization and conditional writes.
No grant is issued unless `--fresh-record-bootstrap` is present. It cannot be combined with
`BUSBAR_RECORD_BOOTSTRAP_RECEIPT`, and it is accepted only with `initialize-fresh-and-serve`.
Every newly created ephemeral process needs its own creation attestation and initialization.
