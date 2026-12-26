# Release trust for first-party plugins (busbar 1.6.0)

busbar 1.6.0 loads a first-party plugin only through a **release seal**: a root-signed keys
document that delegates release signers, and a release manifest those signers signed that lists
the plugin. The documents use the wire format `spec_version` `0.1-provisional`, modelled on TUF.
Which root keys a build compiles in, and the custody of the signing keys, are release provisioning
outside the code; the published key set is in [verify.md](../verify.md).

Code: `crates/busbar-artifact-verifier/src/release_trust/mod.rs` (the chain and its refusals),
`release_trust/wire.rs` (the encoding), `crates/busbar-artifact-verifier/src/sign.rs` (root keys,
`TrustPolicy`, `evaluate`), re-exported by `crates/plugin-loader/src/release_trust/` and
`src/sign.rs`; `crates/plugin-loader/src/pack.rs` (`busbar-plugin-pack`);
`crates/busbar-kernel/src/persistence/plugin_floor.rs` (the rollback floor). Tests:
`crates/plugin-loader/src/tests/release_trust_tests.rs` and `release_seal_tests.rs`.

## 1. The chain

```
ROOT keys (compiled into busbar: BUSBAR_RELEASE_PUBKEY)
  └─ sign ─> KEYS DOCUMENT       role "busbar-plugins": signer key ids + threshold,
                                 expires, version, revocations
                └─ names ─> RELEASE SIGNER(s)
                              └─ sign ─> RELEASE MANIFEST   every artefact of one release:
                                                            name, version, target, sha256
                                           └─ lists ─> ARTEFACT  a plugin's canonical manifest bytes,
                                                                 which pin its library by sha256
```

- **Root.** Busbar embeds public roots only, at build time; there is no runtime override. A root
  signs keys documents, never plugin artefacts. `ROOT_THRESHOLD` is 1: any one embedded,
  non-retired root vouches.
- **Keys document** (TUF's root metadata with its delegation). It names the signer keys of the
  role `busbar-plugins` with a threshold, carries `expires` and `version`, and carries revocations
  of signer key ids and of artefact digests. A new signer, a retired signer and a revocation are
  each a new root-signed keys document; none needs a new busbar binary.
- **Release manifest** (TUF's targets metadata). One per release, signed once, listing every
  artefact for every target.
- **Artefact.** A plugin's canonical manifest bytes (every manifest field except `signature`, as
  sorted-key JSON). They include `sha256`, the library's digest, so the listed hash binds the
  manifest and the library together.

A plugin carries its seal (the keys document and the release manifest) in its manifest's
`signature` field. That field is outside the canonical bytes, so sealing never changes what the
release lists. A sealed tarball is still `manifest.json` plus the library.

## 2. What the loader checks, in order

Each check is one refusal. The **code** is the audit record's stable token (the
`PLUGIN_SKIPPED_TRUST_POLICY` diagnostic, BUSBAR-6002, carries it); the message says what failed
and what to do. No check can be relaxed by `plugins.trust.allow_untrusted`: a missing or invalid
Busbar release proof is a hard refusal, and the opt-in only admits unsigned or unknown-publisher
code, which stays unverified.

| # | Check | Refusal code |
|---|---|---|
| 1 | The keys document parses as one well-formed document of its kind | `release-seal-malformed` |
| 2 | At least `ROOT_THRESHOLD` distinct, non-retired compiled-in roots signed it | `keys-signature`, or `retired-root` when only a retired root signed |
| 3 | It has not expired (`expires` > now). **Install, fetch and update only** | `keys-expired` |
| 4 | Its version is not below this host's keys floor | `keys-rollback` |
| 5 | It names the `busbar-plugins` role with at least one key id and a threshold of 1 or more | `keys-no-role` |
| 6 | The release manifest parses and names the `busbar-plugins` role | `release-seal-malformed` |
| 7 | At least `threshold` distinct, non-revoked signers of the role signed it | `release-signature`; `signer-revoked` when only revoked signers signed; `retired-signer` when only a permanently retired signer signed |
| 8 | The release manifest has not expired. **Install, fetch and update only** | `release-expired` |
| 9 | Neither the canonical-manifest digest nor the library digest is revoked | `digest-revoked` |
| 10 | The release manifest lists the plugin's name and version | `not-in-release` |
| 11 | It lists them for this binary's target (`PLUGIN_TARGET`, its Rust target triple) | `wrong-target` |
| 12 | The listed sha256 equals the sha256 of the plugin's canonical manifest bytes | `hash-mismatch` |
| 13 | **FIPS build under `plugins.trust.fips_strict: true`** (`busbar_crypto::EXTERNAL_PLUGINS == false`): the matched target entry's `custom.attest` names this binary's crypto backend (`busbar_crypto::BACKEND`) and both the `crypto-graph` and `fips-verify` gates, and the plugin is not `known_non_fips` | `crypto_unattested` / `external_crypto` (BUSBAR-6002, rejected `plugin.trust` audit record). When the key is absent it reads as `true` on a FIPS build. Under `fips_strict: false`, unattested, third-party, and `known_non_fips` plugins still load if `plugins.trust` permits them, classified in `/api/v1/admin/plugins` and called out via BUSBAR-6022, `/api/v1/admin/info`, and `plugin.fips.non_compliant`. |

**The gate claim (check 13, #260).** A release seal says who released an artefact; on a FIPS
build that establishes whether a plugin is `fips_verified`. The release signers threshold-sign, in
each target entry, what was checked for it: the crypto backend it was built and checked against, and
the commit at which each of the two gates ran for it (`crypto-graph`: the facade backend is the only
crypto in the graph; `fips-verify`: every shipped object links the validated module alone and boots in
FIPS mode). On a FIPS build, only plugins whose claim names the running backend and both gates (and
that use host cryptography) are classified `fips_verified`. A FIPS build reads an absent `plugins.trust.fips_strict` as `true`,
so by default it refuses every other plugin (`crypto_unattested` /
`external_crypto`). When the operator sets `plugins.trust.fips_strict: false`, those `plugins.trust`
permits load with loud `known_non_fips` / `unverified` callouts
(`BUSBAR-6022`, `/api/v1/admin/info`, `/api/v1/admin/plugins`, and `plugin.fips.non_compliant`).
A build whose backend admits external plugins never reads the claim
for admission (it still refuses a malformed one, `release-seal-malformed`). The plugin's own manifest
and stamp are never trusted for gate claims: the attestation is the release signer's, made after the
gates ran.

**Seals without the claim.** A release sealed before the claim existed, or by a pipeline that did
not run both gates, carries no `attest`. Such a seal still loads on standard builds and on FIPS
builds under `fips_strict: false` (classified `unverified` with `BUSBAR-6022` and
`plugin.fips.non_compliant` callouts), and is refused `crypto_unattested` under `fips_strict: true` (the FIPS default)
until the plugin is re-released with `--attest` and signed again. Nothing is rebuilt; the tarball, its
canonical manifest and its hash are unchanged.

A verification provider failure is `verification-unavailable`. Before any of these checks, the
library's sha256 must equal the manifest's `sha256`, as for every plugin. Nothing defaults open: an
empty role, a zero threshold, an unknown field, an unknown `spec_version`, an unknown `_type` or an
unknown key type is a refusal.

**When expiry is judged.** As in TUF, expiry is judged when a plugin is installed, fetched or
updated, not each time an installed one is used:

- **Judged:** an upload (`POST /api/v1/admin/plugins`) and its preview
  (`POST /api/v1/admin/plugins/inspect`), through `TrustPolicy::release_enforce_expiry = true`; a
  `plugins.fetch` download whose bytes differ from the installed copy (an expired seal is refused
  and nothing is written; the installed copy is kept); `busbar-plugin-pack seal` and `verify`.
- **Not judged:** the boot scan of `plugins.dir`, an explicit rollback to an installed artefact,
  and the conflict scan of the installed set during an upload. An installed plugin never stops
  loading because time passed. Boot still judges every signature, the role and threshold, the
  listing, target and hash, revocations (even in an expired keys document) and the keys floor.
- A `plugins.fetch` that returns the same bytes as the installed copy is judged by boot rules. On
  fetch, the expiry check runs first on the unverified documents, so it can only refuse; a seal
  that passes still has its whole chain verified.

**Keys floor (rollback).** The configured Store keeps the keys floor per host under
`busbar.release_keys_floor.v1`, as an eight-byte big-endian integer, keyed by the length-prefixed
host and the reserved name `busbar-release-keys`. A loaded first-party set whose lowest
keys-document version is below the floor is refused (`keys-rollback`); no plugin rollback pin or
trust opt-in lowers it. When admission raises the floor, it lifts it with a conditional Store
write to the **lowest** keys version in the loaded set, so a mixed set (some files sealed under an
older keys document) keeps loading; a mixed set logs one `KEYS_MIXED` warning naming the lowest
and highest versions.

**Release manifest rollback.** Busbar keeps no floor for release manifests. The per-plugin
anti-downgrade floors already refuse an older version of a plugin this deployment has loaded. A
release manifest's `version` is the signing time in Unix seconds.

**Timestamp role.** None. The loader works offline from what the tarball carries; the keys
document's expiry bounds freeze attacks.

## 3. The wire format (`release_trust/wire.rs`)

**Canonical JSON.** Object keys sorted bytewise, no whitespace, non-negative integers only,
printable ASCII strings only (0x20 to 0x7E) with only `"` and `\` escaped. Anything outside the
subset is refused. For the subset this is byte-identical to OLPC canonical JSON (TUF's).

**Envelope** (TUF's). The signature covers the canonical bytes of `signed`; the verifier
re-canonicalizes `signed` and never trusts the envelope's spacing. Unknown envelope or signature
fields are refused.

```json
{"signatures":[{"keyid":"<hex>","sig":"<hex>"}],"signed":{ ... }}
```

**Key object**, and **key id** = lowercase hex SHA-256 of the key object's canonical bytes:

```json
{"keytype":"ecdsa","keyval":{"public":"04<128 hex>"},"scheme":"ecdsa-sha2-nistp256"}
{"keytype":"ed25519","keyval":{"public":"<64 hex>"},"scheme":"ed25519"}
```

Deviation from TUF: an ECDSA public key is the hex of the 65-byte uncompressed SEC1 point, not PEM.

**Signatures.** ECDSA P-256 (`ecdsa-sha2-nistp256`): ASN.1 DER `SEQUENCE { r, s }` over SHA-256 of
the signed bytes, in hex, verified with aws-lc-rs `ECDSA_P256_SHA256_ASN1` through
`busbar-crypto-backend`. Ed25519: the 64 raw bytes, in hex.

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

**Seal** (in the manifest's `signature` field): `seal:` followed by the canonical JSON
`{"keys":<keys envelope>,"targets":<release manifest envelope>}`. A per-plugin Ed25519 signature
(128 hex digits) never starts with `seal:`, so the two are distinct.

**Root key list** (`BUSBAR_RELEASE_PUBKEY`, a build input): comma-separated entries, each
`<id>:p256:<130 hex>`, `<id>:ed25519:<64 hex>`, `<id>:<64 hex>`, or a bare `<64 hex>` (an unnamed
Ed25519 key, named `ed25519:<first 16 hex>`). A P-256 key must be named; ids are lowercase
`[a-z0-9-]+`; a repeated id or key, or a retired root, is refused. The id names the root in
refusals; signatures find a root by key id.

**The 1.6.0 roots.** A 1.6.0 release build trusts exactly two roots, in this order:
`busbar-offline-root-a` and `busbar-offline-root-b`, two P-256 keys held offline on separate
hardware security keys. Either one alone can sign a keys document, so losing one key loses no
plugin trust. No online or service-held key is a root: `busbar-root-2026` is retired and no
1.6.0 build trusts it. The release build's `BUSBAR_RELEASE_PUBKEY` is exactly
`busbar-offline-root-a:p256:<130 hex>,busbar-offline-root-b:p256:<130 hex>`, and `busbar-release
trust-check --release` refuses a binary that embeds any other list.

## 4. Release flow

1. Build every plugin **unsigned**: `busbar-plugin-pack pack ... --allow-unsigned`. Nothing is
   rebuilt after that.
2. `busbar-plugin-pack release-manifest --version <unix time> --expires <time> --out rm.signed <tarball>=<target>...`
   writes the signed bytes of the one release manifest.
   In a FIPS release it also takes `--attest attest.json`, the gate claim
   `{"backend":"fips","gates":{"crypto-graph":"<commit>","fips-verify":"<commit>"}}`, which it
   writes into every entry. The signing job writes that file only from the receipts of the
   crypto-graph and fips-verify jobs of the same pipeline, which it `needs:` and which may not
   fail, so the claim exists only when both gates passed for exactly these artefacts.
3. The release signer signs `rm.signed` once (a P-256 DER signature, `rm.sig`) with signer
   tooling outside this repository.
4. `busbar-plugin-pack envelope --signed rm.signed --key p256:<signer hex> --signature rm.sig --out release-manifest.json`
   wraps it, refusing a signature that does not verify.
5. For each tarball:
   `busbar-plugin-pack seal <tarball> --keys-doc keys.json --release release-manifest.json --target <triple> --keys <root list> --out signed/<tarball>`.
   It refuses unless the result verifies through the whole chain for its target (`--keys`
   defaults to the list the tool was built with).
6. `busbar-plugin-pack verify <tarball> [--keys <list>] [--target <triple>] [--name <name>] [--version <semver>]`
   re-checks the written bytes: it prints `VERIFIED ...` and exits 0, or `REFUSED <path>: <reason>`
   and exits 1.

A keys document is made with `busbar-plugin-pack keys-doc --spec spec.json --out keys.signed`. The
spec has `version`, `expires`, `signers` (`["p256:<hex>"]`), `threshold`, `revoked_keyids` and
`revoked_digests` (`{"<sha256>": "<why>"}`). A root signs `keys.signed`, and
`busbar-plugin-pack envelope --key <root alg>:<hex> ...` wraps the signature.
`busbar-plugin-pack keyid <alg>:<hex>` prints a key's id.

## 5. Root rotation

`BUSBAR_RELEASE_PUBKEY` accepts several named roots at build time. A keys document delegates
release signers; it cannot add engine roots, so adding or removing a root is an engine update, with
no plugin ABI change. Rotation runs an old-root engine, an overlapping old-and-new-root engine,
then a new-root-only engine. During overlap, the same canonical keys-document bytes may carry both
root signatures: the reader accepts several signatures, while `busbar-plugin-pack envelope` writes
one signature per invocation.

Keep one monotonically increasing keys-document sequence throughout rotation, and reseal the whole
installed set before relying on a higher version: the floor follows the lowest version loaded. A
keys-document revocation removes a delegated signer, not an embedded root. One-of-N root overlap is
not protection against a compromised root; recovery from one requires a replacement engine
authenticated through an independent channel, and must not lower the Store's floors.
