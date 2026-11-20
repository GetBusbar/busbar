# Release trust for first-party plugins (busbar 1.6.0)

Status: **provisional wire format** (`spec_version` `0.1-provisional`). The chain, the checks and
the refusals below are what busbar 1.6.0's loader enforces. The byte encoding is meant to match
ModernCI's release-signing "v1 formats" before 1.6.0 ships, and it lives in one module
(`crates/plugin-loader/src/release_trust/wire.rs`) so that it can change without touching the chain.

This source integration does not provision roots or release signers, generate owner keys, perform
a hardware signing ceremony. That an artefact passed the FIPS release gates is established only by
the gate claim the release signers sign (section 2, check 12). The named
roles below describe the intended provisioning. Actual public roots, signed keys documents and
release artifacts still require owner-controlled provisioning and separate qualification.

Code: `crates/plugin-loader/src/release_trust/` (the chain and the encoding),
`crates/plugin-loader/src/sign.rs` (`first_party_signer`, `evaluate`), `crates/plugin-loader/src/pack.rs`
(the release tooling); the release gate (`busbar-publish-gate`) is owner release tooling outside
this repository that drives `pack.rs`. Tests:
`crates/plugin-loader/src/tests/release_trust_tests.rs` and `release_seal_tests.rs`.

## 1. The chain

```
ROOT keys (compiled into busbar: BUSBAR_RELEASE_PUBKEY)
  └─ sign ─> KEYS DOCUMENT       role "busbar-plugins": signer key ids + threshold,
                                 expires, version (only rises), revocations
                └─ names ─> RELEASE SIGNER(s)
                              └─ sign ─> RELEASE MANIFEST   every artefact of one release:
                                                            name, version, target, sha256
                                           └─ lists ─> ARTEFACT  a plugin's canonical manifest bytes,
                                                                 which pin its library by sha256
```

- **Root.** Busbar embeds public roots only. A root signs keys documents, never plugin artifacts.
  `ROOT_THRESHOLD` is 1: any one active embedded root vouches. The agreed owner authority is
  `busbar-root-2026`, a non-exportable OpenBao transit P-256 key with owner/YubiKey authorization.
  Provisioning, public fingerprint approval and any move to offline custody are separate owner
  actions; source code does not establish that those actions happened.
- **Keys document** (TUF's root metadata, with its delegation to a targets role). It names the
  signer keys of each product role, with a threshold. First-party plugins are the role
  `busbar-plugins`. It carries an `expires` and a `version`. It also carries signed revocations of
  signer keys and of artefact digests. A new release signer, a retired signer and a revocation are
  each a new keys document that a root signs. None of them needs a new busbar binary.
- **Release manifest** (TUF's targets metadata). One per release, signed once. It lists every
  artefact of the release for every target.
- **Artefact.** A plugin's canonical manifest bytes (`sign::canonical_manifest_bytes`: every
  manifest field except `signature`, as sorted-key JSON). They include `sha256`, the library's
  digest, so the listed hash binds the manifest and the library together.

A plugin carries its **seal**, which is the keys document and the release manifest, in its
manifest's `signature` field. That field is outside the canonical bytes, so sealing never changes
what the release lists. A sealed tarball is still `manifest.json` plus the library, and the tarball
format is unchanged.

### 1.6.0 key roles

| Key | Algorithm | Held | Signs |
|---|---|---|---|
| `busbar-root-2026` | ECDSA P-256 | Owner-controlled, non-exportable; custody changes require the owner | keys documents only |
| Pipeline release signer | ECDSA P-256 | Separate non-exportable signer per authorized protected-tag pipeline | release manifests |

All Busbar builds use the same approved root authority. OSS and enterprise plugin releases use
the same `busbar-plugins` role. A new signer or signer revocation is a new monotonically versioned,
expiring root-signed keys document; it does not require a new engine.

## 2. What the loader checks, in order

Each check is one refusal. The **code** goes into the audit record (the `PLUGIN_SKIPPED_TRUST_POLICY`
diagnostic carries the reason, and the reason names the code). The **message** says what failed and
what to do.

| # | Check | Refusal code | Opt-in may admit? |
|---|---|---|---|
| 1 | The seal and both documents parse as one well-formed document of their kind | `release-seal-malformed` | **never** |
| 2 | At least `ROOT_THRESHOLD` distinct compiled-in roots signed the keys document | `keys-signature` | **never** |
| 3 | The keys document has not expired (`expires` > now). **At install, fetch and update only** (see "When expiry is judged") | `keys-expired` | **never** |
| 4 | Its version is not below the highest one this deployment has accepted | `keys-rollback` | **never** (AntiDowngrade) |
| 5 | It names a `busbar-plugins` role with at least one key id and a threshold of 1 or more | `keys-no-role` | **never** |
| 6 | The release manifest names that role, and at least `threshold` distinct, non-revoked keys of the role signed it | `release-signature`, or `signer-revoked` when only revoked signers signed | **never** |
| 7 | The release manifest has not expired. **At install, fetch and update only** | `release-expired` | **never** |
| 8 | Neither the artefact digest nor the library digest is revoked by the keys document | `digest-revoked` | **never** (Revoked) |
| 9 | The release manifest lists the plugin's name and version | `not-in-release` | **never** |
| 10 | It lists them for this binary's target (`PLUGIN_TARGET`, its Rust target triple) | `wrong-target` | **never** |
| 11 | The listed sha256 equals the sha256 of the plugin's canonical manifest bytes | `hash-mismatch` | **never** |
| 12 | **FIPS build only** (`busbar_crypto::EXTERNAL_PLUGINS == false`): the matched target entry's `custom.attest` names this binary's crypto backend (`busbar_crypto::BACKEND`) and both the `crypto-graph` and `fips-verify` gates | `crypto_unattested` (BUSBAR-6002, a rejected `plugin.trust` audit record) | **never** |

**The gate claim (check 12, #260).** A release seal says who released an artefact; on a FIPS
build that is not enough. The release signers also threshold-sign, in each target entry, what was
checked for it: the crypto backend it was built and checked against, and the commit at which each
release gate ran for it (`crypto-graph`: the facade backend is the only crypto in the graph;
`fips-verify`: every shipped object links the validated module alone and boots in FIPS mode). A
FIPS build loads a first-party plugin only when that claim names its own backend and both gates,
and refuses it `crypto_unattested` otherwise, whatever `plugins.trust` says. A build whose backend
admits external plugins never reads the claim for admission (it still refuses a malformed one,
`release-seal-malformed`). The plugin's own manifest and stamp are never read for this: the claim
is the release signer's, made after the gates ran, never the plugin's.

**Seals without the claim.** A release sealed before the claim existed, or by a pipeline that did
not run both gates, carries no `attest`. Such a seal still loads on a build whose backend admits
external plugins, and is refused `crypto_unattested` on a FIPS build until the plugin is
re-released: a new release manifest written with `--attest` and signed again. Nothing is rebuilt;
the tarball, its canonical manifest and its hash are unchanged.

Before any of these checks, the library's sha256 must equal the manifest's `sha256`, as for every
plugin. Nothing here defaults open. An empty role, a zero threshold, an unknown field, an unknown
`spec_version` or an unknown algorithm is a refusal. Busbar is a known authority: a missing or
invalid Busbar release proof is a hard refusal even with `allow_untrusted`. The sole opt-in is for
unsigned or unknown-publisher code, which remains unverified. Integrity, revocation and rollback
are never relaxed. Installed-boot expiry has only the explicit exception below.

**When expiry is judged (TUF's semantics; coordinator ruling 2026-10-28).** TUF judges metadata
expiry when a client fetches or updates, not every time it uses what it already installed.
Busbar does the same:

- **Install, fetch and update judge expiry.** This covers:
  - an upload (`POST /plugins`, which installs or updates) and its preview
    (`POST /plugins/inspect`), through `TrustPolicy::release_enforce_expiry = true` in the root's
    admission;
  - a `plugins.fetch` download: an expired seal is refused and never written;
  - `busbar-plugin-pack seal` and `verify`.
- **Boot does not judge expiry.** This covers the scan of `plugins.dir`, an explicit rollback to an
  installed artefact, and the conflict scan of the installed set during an upload. An installed
  plugin never stops loading because time passed.
- **Boot still judges everything else:**
  - every signature in the chain;
  - the role and its threshold;
  - the listing, target and hash;
  - **revocations of digests and signers, even in a keys document that has expired**;
  - the keys-document **rollback** floor.

A `plugins.fetch` download is judged for expiry only when its bytes are NEW, meaning their
SHA-256 differs from the copy already installed at its target. This covers two cases:

- **A pinned target already on disk** is cached and never downloaded.
- **An unpinned fetch** downloads again on every boot. When it returns the same bytes as the
  installed copy, nothing new is installed, so the boot judges it by boot rules: the chain,
  revocation and rollback, with no expiry. A boot never fails because time passed while the bytes
  stayed the same.

Changed bytes are an install. If their seal has expired, the download is refused with its audit
code, the refusal says the installed copy is kept, and nothing is written.

At install time, the expiry check runs before any key is consulted, as it does in `plugins.fetch`.
This check reads the documents unverified, so it can only refuse. A seal that passes it still has
its whole chain verified.

**Rollback floor.** The configured Store is the application security authority. It keeps the
highest accepted keys-document version per stable host under `busbar.release_keys_floor.v1`, as
an eight-byte unsigned big-endian integer. Its key length-prefixes the host and the reserved
`busbar-release-keys` name. The record is independent of per-plugin version floors and no plugin
rollback pin or trust opt-in lowers it. Its durability follows the configured Store; no application
keys floor is written to a local data-directory marks file.

The registry retains the authenticated keys-document version returned by the same successful
first-party seal evaluation that admitted its exact library bytes. Unverified or linked rows do
not contribute one. Real application admission raises the Store floor with an atomic conditional
transaction; an unknown commit replays the identical operation and candidate until the Store
returns its decision. A concurrent newer version cannot be overwritten by an older candidate.
Inventory and dry-run validation check without raising it. Later evaluations recover the floor
into `TrustPolicy::release_keys_floor`, and the native staging guard rechecks the retained image's
authenticated version before native code runs.

Before the bootstrap Store can be read, required Store, secret and transport images still cross
the existing immutable archive-pin guard from the operator's base configuration. After that Store
is recovered, the earlier manifest inventory is judged against its floors before subsequent
application images can open. The keys-document floor extends these guards; it does not replace
or weaken their exact retained-archive proof.

**Release manifest rollback.** Busbar does not track a floor for release manifests. TUF uses its
snapshot role for that. Busbar instead relies on the per-plugin anti-downgrade marks, which already
refuse an older version of a plugin this deployment has loaded. A release manifest's `version` is
the signing time in Unix seconds, so it rises anyway.

**Timestamp role.** Busbar has none. The loader works offline from what the tarball carries, so it
has no fresh timestamp to fetch. The keys document's expiry is the bound on freeze attacks.

## 3. The wire format (provisional; `release_trust/wire.rs`)

The format is modelled on TUF, and the places where it differs are named.

**Canonical JSON.** Object keys are sorted bytewise, with no whitespace. Numbers are non-negative
integers only. Strings use printable ASCII only (0x20 to 0x7E), and only `"` and `\` are escaped.
Anything outside this subset is refused. For the subset, this is byte-identical to OLPC canonical
JSON (TUF's) and to Python's `json.dumps(v, sort_keys=True, separators=(",", ":"))`.

**Envelope** (TUF's):

```json
{"signatures":[{"keyid":"<hex>","sig":"<hex>"}],"signed":{ ... }}
```

The signature covers the canonical bytes of `signed`. The verifier re-canonicalizes `signed` and
never trusts the envelope's own spacing.

**Key object** (TUF's), and **key id** = lowercase hex SHA-256 of the key object's canonical bytes:

```json
{"keytype":"ecdsa","keyval":{"public":"04<128 hex>"},"scheme":"ecdsa-sha2-nistp256"}
{"keytype":"ed25519","keyval":{"public":"<64 hex>"},"scheme":"ed25519"}
```

Deviation from TUF: TUF writes an ECDSA public key as PEM. This format uses the hex of the 65-byte
uncompressed SEC1 point, which keeps the verifier free of a PEM parser.

**Signatures.**

- ECDSA P-256 (`ecdsa-sha2-nistp256`): ASN.1 DER `SEQUENCE { r, s }` over SHA-256 of the signed
  bytes, in hex. That is what Cloud KMS (`ec-sign-p256-sha256`), a YubiKey PIV slot and
  `openssl dgst -sha256 -sign` all emit, and what TUF uses. DER is used rather than fixed
  `r || s`, so no signer's output is re-encoded. A high-S signature is accepted.
- Ed25519: the 64 raw bytes, in hex, verified strictly.

Busbar verifies P-256 with `ring` (`ECDSA_P256_SHA256_ASN1`), the build's one crypto backend.

**Times.** `YYYY-MM-DDTHH:MM:SSZ`, UTC.

**Keys document** (`_type` `busbar-keys`):

```json
{"signed":{
  "_type":"busbar-keys","spec_version":"0.1-provisional","version":1,"expires":"2027-01-26T00:00:00Z",
  "keys":{"<keyid>":<key object>},
  "roles":{"busbar-plugins":{"keyids":["<keyid>"],"threshold":1}},
  "revocations":{"keyids":["<keyid>"],"digests":{"<sha256>":"<why>"}}},
 "signatures":[{"keyid":"<root keyid>","sig":"<hex DER>"}]}
```

**Release manifest** (`_type` `targets`):

```json
{"signed":{
  "_type":"targets","spec_version":"0.1-provisional","version":1793204252,"expires":"2027-01-26T00:00:00Z",
  "role":"busbar-plugins",
  "targets":{"<name>/<version>/<target>":{"length":1234,"hashes":{"sha256":"<hex>"},
                                          "custom":{"name":"…","version":"…","target":"…",
                                                    "attest":{"backend":"fips",
                                                              "gates":{"crypto-graph":"<40 hex>",
                                                                       "fips-verify":"<40 hex>"}}}}}},
 "signatures":[{"keyid":"<signer keyid>","sig":"<hex DER>"}]}
```

The target path must equal `<name>/<version>/<target>` of its `custom`. `length` and
`hashes.sha256` describe the canonical manifest bytes.

`custom.attest` is optional (absent: no attestation). `backend` is 1-8 bytes of `[a-z0-9-]`, in
`busbar_crypto::BACKEND` spelling; `gates` maps a gate name (1-32 bytes of `[a-z0-9-]`) to the
40-lowercase-hex commit of the gate's own source that ran it, and is never empty. Any other field
is refused. Extra well-formed gate names may be listed; they only add a claim and never widen
admission.

**Seal** (in the plugin manifest's `signature` field): `seal:` followed by the canonical JSON
`{"keys":<keys envelope>,"targets":<release manifest envelope>}`. A per-plugin Ed25519 signature
(128 hex digits, the pre-1.6.0 shape) never starts with `seal:`, so the two are distinct.

**Root key list** (`BUSBAR_RELEASE_PUBKEY`): comma-separated `<id>:p256:<130 hex>`, with
`<id>:ed25519:<64 hex>`, `<id>:<64 hex>` and a bare `<64 hex>` (a run key) also accepted. The id
names the root in refusals. Signatures find a root by key id.

### What may change to match ModernCI v1

The following are all in `wire.rs`, and the chain in `release_trust/mod.rs` does not depend on them:

- the canonicalization;
- the envelope (TUF's, DSSE, or another);
- the key object and key id rule;
- the algorithm tags;
- the signature encodings, including the offline encoding of a WebAuthn assertion;
- the document `_type` names;
- the seal's spelling.

The decoded shapes (`KeysDoc`, `TargetsDoc`, `ReleaseKey`) and the checks in section 2 are the
contract.

## 4. Release flow

These are the required release interfaces; successful publication and owner provisioning are
separate qualification results, not implied by this source integration.

1. ModernCI's candidate checks build every plugin **unsigned** (`busbar-plugin-pack pack`). Nothing
   is rebuilt after that.
2. Once every check is green, the signing step runs:
   - `busbar-plugin-pack release-manifest --version <unix time> --expires <keys doc expiry> --out rm.signed <tarball>=<target>...`
     writes the signed bytes of the one release manifest.
     In a FIPS release it also takes `--attest attest.json`, the gate claim
     `{"backend":"fips","gates":{"crypto-graph":"<commit>","fips-verify":"<commit>"}}`, which it
     writes into every entry. The signing job writes that file only from the receipts of the
     crypto-graph and fips-verify jobs of the same pipeline, which it `needs:` and which may not
     fail, so the claim exists only when both gates passed for exactly these artefacts.
   - The release signer signs `rm.signed` **once**: `CMD rm.signed rm.sig`.
     - The interim CI signer reads the PEM from the step's secret environment through a pipe and
       never writes it to disk.
     - The Cloud KMS signer signs with Cloud KMS.
     - The PIV signer signs with PIV 9C.
     These signer commands are release tooling outside this repository.
   - `busbar-plugin-pack envelope --signed rm.signed --key p256:<signer> --signature rm.sig --out release-manifest.json`
     refuses a signature that does not verify.
   - For each tarball, `busbar-plugin-pack seal <tarball> --keys-doc keys.json --release release-manifest.json --target <t> --keys <root list> --out signed/<tarball>`.
     It refuses unless the result verifies through the whole chain for its target.
   - `busbar-plugin-pack verify` runs again on the written bytes.
3. The owner's gate (`busbar-publish-gate sign` / `plugin-release`) runs the same sequence through
   `seal_release`, with `--k1-sign-cmd` as the signer command. Its trust file names the root list
   (`k1`), the release signer (`release_signer`) and the current keys document (`keys_doc`).

A keys document is made with `busbar-plugin-pack keys-doc --spec spec.json --out keys.signed`. The
spec has these fields: `version`, `expires`, `signers` (as `["p256:<hex>"]`), `threshold`,
`revoked_keyids` and `revoked_digests`. A root signs `keys.signed` (an owner-authorized external signer
command, `CMD keys.signed keys.sig`), and `busbar-plugin-pack envelope --key <root> ...` wraps the signature.

## 5. Root rotation

`BUSBAR_RELEASE_PUBKEY` accepts multiple named public roots at build time. It is not a runtime
environment override. A keys document delegates release signers; it cannot add engine roots.
A 1.x engine update can add a new root without a plugin ABI change. Planned rotation uses
an old-root engine, an overlapping old+new-root engine, then a new-root-only engine. During
overlap, identical canonical keys-document bytes may carry both root signatures. The existing
wire reader accepts this; the `envelope` CLI currently produces one signature per invocation.

Keep one monotonically increasing keys-document sequence throughout rotation. Prepare a complete
resealed boot cohort before accepting a higher version: older installed seals may then fail the
host's rollback floor. Offline bundles need the matching engine and full artifact cohort.
A keys-document revocation removes a delegated signer, not an embedded root. Removing a root
requires an authenticated engine update, and enforcing the minimum safe engine version belongs
to deployment policy. One-of-N overlap is not multi-party compromise protection.

Do not overlap with a known-compromised root as a recovery guarantee. Authenticate a replacement
engine through the independent trusted distribution channel. A compromised root can poison
version floors; recovery must not silently lower them. Custody, production fingerprints, overlap
cutoffs, retirement and incident recovery require owner-controlled decisions and ceremony.
