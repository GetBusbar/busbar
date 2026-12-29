// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use crate::metadata::rows::{lookup_known_non_fips, FipsClassification, FipsStatus};
use crate::metadata::{rendering, settings_schema::statement_schema};
use crate::verification::{VerificationError, Verifier};
use busbar_crypto::{self as crypto, ed25519};
use busbar_plugin_sdk::json;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const FIRST_PARTY_PUBLISHER: &str = "busbar";

/// Prefix-free ASCII domain tag (NUL-terminated) for ML-DSA-65 co-signatures on third-party
/// plugin manifests.
pub const MANIFEST_MLDSA65_DOMAIN: &[u8] = b"busbar.plugin.manifest.mldsa65.v1\0";

/// An Ed25519 signature, as the 64 bytes of RFC 8032.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Signature([u8; 64]);

impl Signature {
    /// The signature encoded as `bytes`.
    #[must_use]
    pub fn from_bytes(bytes: &[u8; 64]) -> Self {
        Self(*bytes)
    }

    /// The signature encoded as `bytes`, which must be 64 long.
    pub fn from_slice(bytes: &[u8]) -> Result<Self, crypto::Error> {
        <[u8; 64]>::try_from(bytes)
            .map(Self)
            .map_err(|_| crypto::Error::Invalid("Ed25519 signature is not 64 bytes"))
    }

    /// The encoded signature.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 64] {
        self.0
    }
}

/// Something that signs a message with Ed25519.
pub trait Signer {
    /// The signature of `msg`.
    fn sign(&self, msg: &[u8]) -> Signature;
}

/// An Ed25519 private key, over the crypto facade.
pub struct SigningKey(ed25519::SigningKey);

impl SigningKey {
    /// The key whose RFC 8032 seed is `seed`.
    ///
    /// # Panics
    /// If the crypto backend refuses a well-formed seed (never in core's software backend); use
    /// [`SigningKey::try_from_seed`] to handle that.
    #[must_use]
    pub fn from_bytes(seed: &[u8; 32]) -> Self {
        Self::try_from_seed(seed).expect("the crypto backend refused an Ed25519 seed")
    }

    /// The key whose RFC 8032 seed is `seed`, or why the backend refused it.
    ///
    /// # Errors
    /// Returns the crypto backend's error if it cannot import the seed.
    pub fn try_from_seed(seed: &[u8; 32]) -> Result<Self, crypto::Error> {
        ed25519::SigningKey::from_seed(seed).map(Self)
    }

    /// The 32-byte seed.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        *self.0.seed()
    }

    /// The public key.
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        VerifyingKey::from_facade(self.0.verifying_key())
    }
}

impl Signer for SigningKey {
    fn sign(&self, msg: &[u8]) -> Signature {
        Signature(self.0.sign(msg))
    }
}

impl Clone for SigningKey {
    fn clone(&self) -> Self {
        Self::from_bytes(&self.to_bytes())
    }
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SigningKey(..)")
    }
}

/// An Ed25519 public key, over the crypto facade.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct VerifyingKey {
    pub(crate) key: ed25519::VerifyingKey,
    bytes: [u8; 32],
}

impl VerifyingKey {
    pub(crate) fn from_facade(key: ed25519::VerifyingKey) -> Self {
        Self {
            bytes: key.to_bytes(),
            key,
        }
    }

    /// The key encoded as `bytes`.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, crypto::Error> {
        ed25519::VerifyingKey::from_bytes(bytes).map(Self::from_facade)
    }

    /// The encoded key.
    #[must_use]
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.bytes
    }

    /// The encoded key.
    #[must_use]
    pub fn to_bytes(&self) -> [u8; 32] {
        self.bytes
    }

    /// Whether the key is a small-order point.
    #[must_use]
    pub fn is_weak(&self) -> bool {
        self.key.is_weak()
    }

    /// Verify `signature` over `msg` strictly: `Err` for a bad signature, a weak key, a
    /// small-order `R` or a non-canonical `S`.
    pub fn verify_strict(&self, msg: &[u8], signature: &Signature) -> Result<(), crypto::Error> {
        self.key.verify_strict(msg, &signature.0)
    }
}

/// The plugin kinds this binary understands. ONE plugin subsystem: `kind` only selects which kind's
/// table the door answers and which engine subsystem consumes it; discovery/trust/validation are
/// shared. Each kind's manifest `abi_version` is that kind's one version (`supported_abi`, THE DESIGN
/// §11.2). Every kind, `plane` and `transport` included, loads only through its door.
#[rustfmt::skip]
pub const KNOWN_KINDS: &[&str] = &["store", "auth", "hook", "secret", "export", "plane", "transport"];

pub const HOST_IDENTITY: &str = "busbar";

/// One first-party ROOT key this build trusts: the id every refusal names, and the public key.
/// A root key vouches for keys documents ([`crate::release_trust`]); plugin admission requires
/// a delegated release seal, never a bare root signature on an artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirstPartyKey {
    /// The key's name (`busbar-plugins-root`), stated beside it in the key list. A bare-hex entry
    /// (a run key, a test key) is named `ed25519:<first 16 hex digits>` ([`FirstPartyKey::unnamed`]).
    pub id: String,
    /// The public key.
    pub key: ReleaseKey,
}

pub use crate::release_trust::ReleaseKey;

impl FirstPartyKey {
    pub fn unnamed(key: VerifyingKey) -> Self {
        let hex = hex::encode(key.as_bytes());
        FirstPartyKey {
            id: format!("ed25519:{}", &hex[..16]),
            key: ReleaseKey::Ed25519(key),
        }
    }

    #[must_use]
    pub fn retired_reason(&self) -> Option<&'static str> {
        self.key.retired_reason()
    }
}

const RELEASE_KEYS_ENV: &str = "BUSBAR_RELEASE_PUBKEY";

pub fn parse_release_keys(spec: &str) -> Result<Vec<FirstPartyKey>, String> {
    Verifier::unrestricted()
        .parse_release_keys(spec)
        .map_err(|error| error.to_string())
}

pub(crate) fn parse_release_keys_guarded(
    verifier: &Verifier<'_>,
    spec: &str,
) -> crate::verification::Result<Vec<FirstPartyKey>> {
    let mut keys: Vec<FirstPartyKey> = Vec::new();
    for (i, entry) in spec.split(',').map(str::trim).enumerate() {
        let n = i + 1;
        if entry.is_empty() {
            return Err(format!("{RELEASE_KEYS_ENV} entry {n} is empty").into());
        }
        let parts: Vec<&str> = entry.split(':').map(str::trim).collect();
        let (id, key) = match parts.as_slice() {
            [hex_key] => (
                None,
                verifier
                    .public_key_from_hex(hex_key)
                    .map(ReleaseKey::Ed25519),
            ),
            [id, hex_key] | [id, "ed25519", hex_key] => (
                Some(*id),
                verifier
                    .public_key_from_hex(hex_key)
                    .map(ReleaseKey::Ed25519),
            ),
            [id, "p256", hex_key] => (
                Some(*id),
                crate::release_trust::wire::p256_from_hex_guarded(verifier, hex_key),
            ),
            [id, "mldsa65", hex_key] => (
                Some(*id),
                crate::release_trust::wire::mldsa65_from_hex_guarded(verifier, hex_key),
            ),
            [_, alg, _] => (
                None,
                Err(format!("algorithm '{alg}' is not one of ed25519, p256, mldsa65").into()),
            ),
            _ => (
                None,
                Err("is not <id>:<algorithm>:<hex>, <id>:<hex> or <hex>".into()),
            ),
        };
        let key =
            key.map_err(|e| e.map_refused(|e| format!("{RELEASE_KEYS_ENV} entry {n}: {e}")))?;
        let key = match (id, key) {
            (Some(id), _) if !valid_name(id) => {
                return Err(format!(
                    "{RELEASE_KEYS_ENV} entry {n}: key id '{id}' is not lowercase [a-z0-9-]+"
                )
                .into());
            }
            (Some(id), key) => FirstPartyKey {
                id: id.to_string(),
                key,
            },
            (None, ReleaseKey::Ed25519(k)) => FirstPartyKey::unnamed(k),
            (None, ReleaseKey::P256(_)) => {
                return Err(
                    format!("{RELEASE_KEYS_ENV} entry {n}: a p256 key must be named").into(),
                );
            }
            (None, ReleaseKey::MlDsa65(_)) => {
                return Err(
                    format!("{RELEASE_KEYS_ENV} entry {n}: a mldsa65 key must be named").into(),
                );
            }
        };
        if let Some(why) = key.retired_reason() {
            return Err(format!(
                "{RELEASE_KEYS_ENV} entry {n}: root '{}' is retired: {why}",
                key.id
            )
            .into());
        }
        if let Some(dup) = keys.iter().find(|k| k.id == key.id || k.key == key.key) {
            return Err(format!(
                "{RELEASE_KEYS_ENV} entry {n} ('{}') repeats the id or key of '{}'",
                key.id, dup.id
            )
            .into());
        }
        keys.push(key);
    }
    Ok(keys)
}

/// Resolve the embedded trust anchors, reporting invalid build-time configuration.
pub fn try_embedded_release_keys() -> Result<Vec<FirstPartyKey>, String> {
    configured_roots(option_env!("BUSBAR_RELEASE_PUBKEY"))
}

fn configured_roots(spec: Option<&str>) -> Result<Vec<FirstPartyKey>, String> {
    Ok(spec
        .map(parse_release_keys)
        .transpose()?
        .unwrap_or_default())
}

/// The parse error of a malformed build-time release-key spec (`None` when absent or valid).
#[cfg(any(test, feature = "test-support"))]
fn release_key_parse_error(spec: Option<&str>) -> Option<String> {
    spec.and_then(|s| parse_release_keys(s).err())
        .map(|e| e.to_string())
}

pub const RETIRED_RELEASE_KEYS: &[(&str, &str)] = &[(
    "b18395a332803151b9cd40a71489a86a96d8bea3ee6a37a45f59dec197bacba7",
    "the busbar 1.5 CI release key, retired 2026-10-28: its private seed was held in a CI-host \
     organisation secret every repository could read, and a copy was found on disk, so its \
     signature no longer proves busbar made the plugin",
)];

type RetiredSigner<'a> = (VerifyingKey, &'a str, &'a str);

fn retired_signer<'a>(
    verifier: &Verifier<'_>,
    manifest: &Manifest,
    list: &[(&'a str, &'a str)],
) -> crate::verification::Result<Option<RetiredSigner<'a>>> {
    let Some(sig) = hex::decode(manifest.signature.trim())
        .ok()
        .and_then(|s| <[u8; 64]>::try_from(s.as_slice()).ok())
    else {
        return Ok(None);
    };
    let canonical = canonical_manifest_bytes(manifest);
    for &(hex_key, why) in list {
        let key = match verifier.public_key_from_hex(hex_key) {
            Ok(key) => key,
            Err(VerificationError::Refused(_)) => continue,
            Err(error @ VerificationError::Unavailable(_)) => return Err(error),
        };
        if verifier
            .verify(&ReleaseKey::Ed25519(key), &canonical, &sig)
            .map_err(VerificationError::Unavailable)?
        {
            return Ok(Some((key, hex_key, why)));
        }
    }
    Ok(None)
}

const REVOKED_DIGESTS: &[(&str, &str)] = &[];

#[must_use]
pub fn revoked_digests() -> BTreeMap<String, String> {
    REVOKED_DIGESTS
        .iter()
        .map(|(digest, why)| (digest.to_ascii_lowercase(), (*why).to_owned()))
        .collect()
}

/// The signed manifest that travels inside every plugin tarball. Every field except `signature` is
/// covered by the signature (via [`canonical_manifest_bytes`]), so none can be altered undetected.
///
/// `deny_unknown_fields`: a manifest with fields this binary does not understand FAILS structural
/// validation (fail-closed) rather than silently dropping content the signature may cover.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// Canonical plugin name, e.g. `busbar-store-example-plugin`. Lowercase `[a-z0-9-]+`.
    pub name: String,
    /// Short config alias, e.g. `example` - what `governance.store:` may reference. Lowercase
    /// `[a-z0-9-]+`. May equal `name`.
    pub alias: String,
    /// Plugin category (see [`KNOWN_KINDS`]). Selects the kind's door the cdylib exports and the
    /// engine subsystem that consumes it; everything else about the plugin machinery is shared.
    pub kind: String,
    /// The plugin's release version (semver, e.g. `1.5.0`).
    pub version: String,
    /// The publisher identity. `busbar` is reserved for first-party plugins, whose release seals
    /// verify through the embedded roots. Third-party trust is configured in
    /// `plugins.trust.publishers`.
    pub publisher: String,
    /// Which version of busbar's C plugin ABI (for this `kind`) the cdylib was built against.
    pub abi_version: u32,
    /// Hex SHA-256 of the library bytes (case-insensitive) - binds this manifest to that exact binary.
    pub sha256: String,
    /// First-party plugins require a `seal:` release seal containing the signed keys document
    /// and release manifest. The release manifest binds the SHA-256 of [`canonical_manifest_bytes`]
    /// to the plugin's name, version, and target. Signed third-party plugins use a hex-encoded
    /// Ed25519 signature over the canonical bytes. The packer writes lowercase hex.
    #[serde(default)]
    pub signature: String,
    /// Optional hex-encoded pure FIPS 204 ML-DSA-65 co-signature over
    /// `b"busbar.plugin.manifest.mldsa65.v1\0" || canonical_manifest_bytes(manifest)` for
    /// third-party publishers configured with ML-DSA-65 keys. Excluded from
    /// [`canonical_manifest_bytes`]. Refused on first-party (`publisher == "busbar"`) manifests,
    /// which authenticate exclusively through the `seal:` TUF release envelope.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mldsa65_signature: Option<String>,
    /// One-line description (display only; signed).
    #[serde(default)]
    pub description: String,
    /// Homepage/website (display only; signed).
    #[serde(default)]
    pub homepage: String,
    /// SPDX license id (display only; signed).
    #[serde(default)]
    pub license: String,
    /// ADVISORY declared intent (`kind: hook` only): what caller content the plugin ASKS to receive
    /// (`needs.prompt`, `needs.user`). SIGNED (covered by the signature, so it cannot be spoofed) and
    /// surfaced to the admin at register/load so they know what a grant would expose. It is ADVISORY:
    /// the operator's config grant remains the ENFORCEMENT — the core projects `prompt`/`user` ONLY
    /// when BOTH the manifest declares the need AND the operator grants it (belt-and-suspenders). A
    /// plugin that never declares a need can never be handed content, even on a fat-fingered grant.
    /// Absent (`{}`) for non-hook kinds and for hooks that ask for nothing. Serde-default so older
    /// manifests (and every non-hook plugin) parse unchanged.
    #[serde(default)]
    pub needs: HookNeeds,
    /// The plugin's `settings` shape as a JSON Schema (2020-12) document, serialized to a string
    /// (kept as a string, not a nested `json::Value`, so `canonical_manifest_bytes`'s
    /// sorted-key re-serialization can never reorder keys INSIDE the schema and silently change
    /// what was signed - the schema's own byte-for-byte text is what's covered). SIGNED, so an
    /// operator (or `GET /plugins/{name}/schema`) can trust it without ever loading the plugin -
    /// `GET /plugins` is manifest-only and never dlopens anything. Absent (`None`) for a plugin
    /// that hasn't been re-packed with a schema yet; serde-default so every existing manifest
    /// this session already produced still parses unchanged. A field marked `"x-busbar-secret":
    /// true` in the schema is validated by callers against a `oneOf` secret-reference shape
    /// (`{"env": "..."}` / `{"file": "..."}` / `{"module": "...", "key": "..."}`), never a bare
    /// string.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub settings_schema: Option<String>,
    /// Legacy self-attestation that the settings schema was derived from the Rust config type.
    /// The old packer copied the caller's `--schema-derived` flag into this signed field.
    /// It remains readable in stored manifests and defaults to `false`. Native packing
    /// rejects the flag, and native manifests require `false`. The native schema comes from
    /// the image's `describe` entry and is included in the signed Statement.
    #[serde(default)]
    pub schema_derived: bool,
    /// The product this manifest was packaged for, such as [`HOST_IDENTITY`] for the OSS engine
    /// or `busbar-ui` for a sibling product. The field is signed. At load time,
    /// [`validate_structure`] rejects a declared identity that differs from the caller's host
    /// identity because products can use the same `kind` for incompatible payload contracts.
    /// An omitted `host` passes the host identity check for any caller, preserving compatibility
    /// with manifests packed before this field existed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    /// What the plugin DECLARES it will say to the host beyond its kind's answers (K9a, the export
    /// kind's host seams): the metric series it emits, the diagnostics it raises and the settings
    /// keys that name its destinations. SIGNED like every other field, so a grant the host makes on
    /// a declaration is made on what the publisher signed. Absent (empty) for every manifest packed
    /// before the section existed, and skipped when empty, so their canonical bytes — and therefore
    /// their signatures — are unchanged.
    #[serde(default, skip_serializing_if = "Declares::is_empty")]
    pub declares: Declares,
    /// THE STATEMENT, as its canonical rendering in lowercase hex
    /// ([`rendering`](crate::metadata::rendering)): rendered from the plugin's door
    /// by busbar-plugin-pack and SIGNED with everything else, so every reader that must not open the
    /// plugin (`--validate`, `--list-plugins`) reads the plugin's facts from here, and the loader
    /// compares it with the door's own Statement byte for byte when it admits the plugin. Absent
    /// for a library with no door (a pre-1.6.0 artifact), and skipped when absent, so every
    /// manifest packed before it keeps its canonical bytes and its signature.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement: Option<String>,
    /// The FORMER NAMES the plugin answers to beside `name` and `alias`: the manifest names its
    /// earlier releases carried, so configurations using a prior name still resolve the
    /// same plugin after a rename.
    /// Native manifests include the alias exactly once among at most eight names of at most
    /// 64 bytes each, unless the alias is `name` itself, which is never a former name. Legacy
    /// manifests omit the alias from this list.
    /// Each is a reference the registry resolves exactly as it resolves the alias, and each is held
    /// to the alias's rules (lowercase `[a-z0-9-]+`) and to phase 3's collision checks. SIGNED like
    /// every field; `busbar-plugin-pack --former-name` (repeatable) writes it from plugins.yaml's
    /// `former_names:`. Absent on every manifest packed before it existed, and skipped when empty,
    /// so their canonical bytes, and therefore their signatures, are unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub former_names: Vec<String>,
}

impl Manifest {
    pub fn config_names(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.alias.as_str()).chain(self.former_names.iter().map(String::as_str))
    }

    pub fn identities(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.name.as_str()).chain(self.config_names())
    }

    pub fn answers_to(&self, word: &str) -> bool {
        self.identities().any(|n| n == word)
    }

    pub fn stated_rendering(&self) -> Result<Option<Vec<u8>>, String> {
        self.statement
            .as_deref()
            .map(|h| {
                if h.bytes().any(|b| b.is_ascii_uppercase()) {
                    return Err("manifest statement is not lowercase hex".to_string());
                }
                hex::decode(h).map_err(|e| format!("manifest statement is not hex: {e}"))
            })
            .transpose()
    }

    fn checked_statement(&self) -> Result<Option<(Vec<u8>, rendering::Read)>, String> {
        self.stated_rendering()?
            .map(|b| {
                let stated = rendering::read(&b).map_err(|e| {
                    format!(
                        "manifest statement is not a Statement rendering: byte {} is not {}",
                        e.at, e.what
                    )
                })?;
                statement_schema(&stated.settings_schema)?;
                stated.reference_fields()?;
                Ok((b, stated))
            })
            .transpose()
    }

    pub fn stated(&self) -> Result<Option<rendering::Read>, String> {
        Ok(self.checked_statement()?.map(|(_, stated)| stated))
    }

    /// A schema declared in the Statement takes precedence over the legacy manifest field.
    /// Use the legacy field when the Statement is absent or declares no schema.
    pub fn settings_schema_text(&self) -> Result<Option<String>, String> {
        let schema = match self.stated()? {
            Some(stated) => statement_schema(&stated.settings_schema)?,
            None => None,
        };
        Ok(schema.or_else(|| self.settings_schema.clone()))
    }
}

pub use crate::metadata::observe::{DiagnosticDecl, SeriesDecl};

/// A manifest's `declares` section — the statements a plugin makes ABOUT ITSELF that the host
/// grants or refuses at open, never trusts as-is (the export ABI's minor, `EXPORT_ABI_MINOR`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Declares {
    /// The metric series the plugin emits (S1, the first-party metric namespace): granted to a
    /// first-party plugin only — see [`crate::metadata::observe::SeriesDecl`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub metrics: Vec<crate::metadata::observe::SeriesDecl>,
    /// The `BUSBAR-NNNN` diagnostics the plugin raises: registered into the host's catalogue
    /// for a first-party plugin — see [`crate::metadata::observe::DiagnosticDecl`].
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<crate::metadata::observe::DiagnosticDecl>,
    /// The SETTINGS KEYS that name a destination the host opens for the plugin (S4, the
    /// destination handle): the host resolves each against the operator's settings at open, and
    /// the plugin's host ops name the key, never a path.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub destinations: Vec<String>,
    /// How many archives the host's disk lane keeps when it rolls a declared destination over
    /// (THE DESIGN: `disk.append` rotation is declared per destination, `{path_key,
    /// rotate_size_key, keep}`), keyed by the destination's settings key; the host turns it into
    /// its rotation (the host's declared disk rotation). `0`: no archive — a due
    /// file is truncated in place, 1.5.5's request-log rollover. A destination not named here takes
    /// the host's undeclared-rotation default. Left off the wire when empty, so every
    /// manifest packed before the field existed keeps its canonical bytes.
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub keep: BTreeMap<String, u32>,
    /// The EGRESS POLICY the host applies to every request the plugin asks it to admit or carry
    /// (K9e-2, export ABI minor 10) — see [`EgressPolicy`]. Granted to a first-party plugin only
    /// when it is not the default; the default is left off the wire, so every manifest packed
    /// before the field existed keeps its canonical bytes.
    #[serde(skip_serializing_if = "EgressPolicy::is_default")]
    pub egress: EgressPolicy,
    /// The plane's BREAKER FACTS: how its members' breaker cells treat a transient
    /// failure that does not trip them — see [`BreakerDecl`]. Absent, the host's default posture
    /// holds; left off the wire when absent, so every manifest packed before the field existed
    /// keeps its canonical bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub breaker: Option<BreakerDecl>,
    /// THE DISK NEED (THE DESIGN §11.11 R4, as the OWNER amended it 2026-10-13): the plugin's
    /// source reads the local disk. Stated by a `kind: secret` plugin ONLY (no other kind may claim
    /// the exception; [`validate_identity`] refuses it elsewhere): the host runs its `resolve` on the
    /// bounded disk lane at config time and refuses it on a request path. Left off the wire when
    /// false, so every manifest packed before the field existed keeps its canonical bytes.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub disk: bool,
    /// The hook facts a `kind: hook` plugin declares
    /// as structured answers; see [`HookDecl`]. Absent, the
    /// hook is judged and served as every hook before the field existed (it may order); left off
    /// the wire when absent, so every manifest packed before the field existed keeps its canonical
    /// bytes.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hook: Option<HookDecl>,
}

/// A hook's declared FACTS (`declares.hook`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookDecl {
    /// Whether the hook's `decide` ever answers an order (PREFER). `false`: it always abstains, the
    /// conformance suite judges it on abstain-only and fails it if it orders, and the loader refuses
    /// an order it answers at run. Absent, `true`.
    #[serde(default = "HookDecl::orders_by_default")]
    pub orders: bool,
}

impl HookDecl {
    const fn orders_by_default() -> bool {
        true
    }
}

/// A plane's declared breaker facts (`declares.breaker`): per-plane facts about the
/// breaker cells of its members, which the host reads and applies to that plane's cells alone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BreakerDecl {
    /// Whether a transient failure BELOW the trip threshold still benches the member's cell for a
    /// cooldown. `false`: a cell refuses only on a TRIP (the host's trip thresholds), an upstream
    /// `Retry-After` still honoured.
    pub bench_below_trip_threshold: bool,
}

/// The EGRESS POLICY the host applies to every request a sink asks it to admit or carry (K9e-2,
/// export ABI minor 10). A sink's manifest DECLARES one (`declares.egress`); absent, it is
/// [`EgressPolicy::OpenWeb`]. The host grants any other policy to a FIRST-PARTY sink only, and the
/// policy's rules are the host's — a sink names which, never what they are.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EgressPolicy {
    /// The open web (the request-log webhook's policy): `https://` only; loopback, link-local,
    /// private, CGNAT and cloud-metadata targets refused.
    #[default]
    OpenWeb,
    /// A telemetry COLLECTOR (the span exporter's policy): `https://`, or plaintext `http://` to a
    /// loopback collector only; link-local, private, CGNAT and cloud-metadata targets refused.
    Collector,
}

impl EgressPolicy {
    pub const fn as_token(self) -> &'static str {
        match self {
            EgressPolicy::OpenWeb => "open-web",
            EgressPolicy::Collector => "collector",
        }
    }

    pub fn is_default(&self) -> bool {
        *self == EgressPolicy::OpenWeb
    }
}

impl Declares {
    pub fn from_declares_json(bytes: &[u8]) -> Result<Declares, String> {
        let mut doc = json::parse_value_bounded(bytes, 127)
            .map_err(|e| format!("not a `declares` section: {e}"))?;
        if let Some(needs) = doc.as_object_mut().and_then(|m| m.remove("needs")) {
            let list = needs
                .as_array()
                .ok_or_else(|| format!("`needs` is not a list of transport schemes: {needs}"))?;
            for n in list {
                if !n.as_str().is_some_and(|s| !s.is_empty()) {
                    return Err(format!("`needs`: {n} is not a transport scheme"));
                }
            }
        }

        if let Some(m) = doc.as_object_mut() {
            m.remove("contract_abi");
        }
        let read: Self =
            json::from_value(&doc).map_err(|e| format!("not a `declares` section: {e}"))?;

        if let Some(key) = read.keep.keys().find(|k| !read.destinations.contains(k)) {
            return Err(format!(
                "not a `declares` section: `keep` names `{key}`, which is not a declared destination"
            ));
        }
        Ok(read)
    }

    pub fn is_empty(&self) -> bool {
        self.metrics.is_empty()
            && self.diagnostics.is_empty()
            && self.destinations.is_empty()
            && self.keep.is_empty()
            && self.egress.is_default()
            && self.breaker.is_none()
            && !self.disk
            && self.hook.is_none()
    }

    #[must_use]
    pub fn hook_orders(&self) -> bool {
        self.hook.is_none_or(|h| h.orders)
    }
}

/// The advisory declared-intent block a `kind: hook` plugin's manifest may carry (`needs:`). Each
/// axis mirrors the operator grant ladder but is only a REQUEST — the operator grant enforces. Fields
/// serde-default to `no` so a manifest omitting `needs` (or omitting an axis) declares no need.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct HookNeeds {
    /// Declared PROMPT need: `no` (default) | `ro` (asks to read prompt content) | `rw` (asks to
    /// read + rewrite). The core sends prompt content only when this is at/above the operator's
    /// grant intent AND the operator grants it.
    pub prompt: NeedLevel,
    /// Declared caller-IDENTITY need: `no` (default) | `ro` (asks for the key id/name + end-user).
    pub user: NeedLevel,
}

impl HookNeeds {
    pub fn declares_any(&self) -> bool {
        self.prompt != NeedLevel::No || self.user != NeedLevel::No
    }
}

pub use crate::metadata::rows::NeedLevel;

/// How a plugin was permitted to load when it is NOT signed by a trusted key - the operator's
/// EXPLICIT opt-in (never a silent default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AllowReason {
    /// No configured authority authenticates this artifact; the operator permits untrusted code.
    Untrusted,
}

impl AllowReason {
    /// The `plugins.trust` setting this admission rests on, as the audit record names it.
    #[must_use]
    pub const fn setting(self) -> &'static str {
        match self {
            Self::Untrusted => "allow_untrusted",
        }
    }
}

/// The resolved trust policy: the embedded first-party key, the allowlisted third-party publisher
/// keys, the EXPLICIT opt-in flags, and the anti-downgrade floors. Built from `plugins.trust` +
/// `plugins.min_versions` config (plus the embedded release key and the binary's own version).
///
/// DEFAULT posture (`allow_untrusted: false`): an untrusted plugin (unsigned OR signed by a
/// non-allowlisted publisher) is REJECTED - logged and skipped, never `dlopen`ed.
#[derive(Clone, Default)]
pub struct TrustPolicy {
    /// The embedded busbar release public key ([`try_embedded_release_keys`]). `None` in a build with
    /// no embedded key: first-party plugins then cannot verify (they are treated as unsigned).
    pub first_party_key: Option<VerifyingKey>,
    /// Named release roots. When nonempty these replace the compatibility single-key field.
    pub first_party_keys: Vec<FirstPartyKey>,
    /// Permanently revoked library SHA-256 digests (hex of either case), with their operator-facing
    /// reason.
    pub revoked: BTreeMap<String, String>,
    /// Highest authenticated keys-document version accepted by this deployment's Store.
    pub release_keys_floor: u64,
    /// The Unix clock used by release verification; None uses the system clock.
    pub release_clock: Option<u64>,
    /// Enforce document expiry for new installs; boot of installed bytes checks the chain,
    /// revocations and rollback without failing merely because time has passed.
    pub release_enforce_expiry: bool,
    /// The running binary's version (`CARGO_PKG_VERSION`). Informational (error text/telemetry)
    /// only: it is NOT a floor. First-party plugins version on their own independent lines
    /// (1.0.x stores/auth/hooks under a 1.5.0 engine), so the pre-release
    /// automatic "plugin >= binary version" floor would have rejected every correctly-signed
    /// current first-party release and was removed before 1.5.0 shipped.
    pub binary_version: String,
    /// PER-PLUGIN anti-downgrade OVERRIDES for every trusted publisher (the name is historical): the
    /// explicit, audited rollback pins (1.5.0).
    /// `name` -> the pinned minimum version. A pin REPLACES that name's automatic high-water floor
    /// ([`first_party_high_water`](Self::first_party_high_water)) — it is how an operator rolls a
    /// trusted plugin (Busbar or a configured publisher) back on purpose. Scoping per name keeps a rollback of plugin A from ever
    /// changing what plugin B is allowed to be.
    pub first_party_floors: BTreeMap<String, String>,
    /// The AUTOMATIC ANTI-DOWNGRADE FLOOR of every trusted publisher (Busbar and those configured in
    /// `publishers`; the name is historical): per-plugin-name HIGH-WATER MARKS — `name` -> the
    /// highest `version` of that name this deployment has actually SEEN AND LOADED.
    ///
    /// This is the control `docs/plugins.md` promises (security section, item 3). A validly-signed but OLD
    /// release is still a signed artifact an attacker with write access to `plugins.dir` can replay:
    /// it verifies against the embedded release key and, with nothing to compare it against, loads as
    /// `first-party` with no warning. The mark is what it is compared against. A name absent here
    /// carries NO floor — a FIRST install is not a downgrade, and the mark is only ever raised by a
    /// load this deployment itself performed.
    ///
    /// It is deliberately NOT the binary's version ([`binary_version`](Self::binary_version)): first-
    /// party plugins version on their own independent lines, so a binary floor rejected every
    /// correctly-signed current release. The high-water mark couples to the PLUGIN's own line.
    ///
    /// [`first_party_floors`](Self::first_party_floors) — the explicit, audited rollback pin —
    /// REPLACES this floor for the pinned name, and for that name only. That is the documented way
    /// past it, and it is why an operator can still roll a first-party plugin back on purpose.
    ///
    /// Set by the caller; the plugin loader never fills it from a file (the automatic first-party
    /// floor is the configured Store's).
    pub first_party_high_water: BTreeMap<String, String>,
    /// Operator-configured publisher authority, scoped to exact artifact names.
    pub publishers: BTreeMap<String, PublisherTrust>,
    /// Explicit permission for unsigned or unknown-publisher code, never known-invalid proof.
    pub allow_untrusted: bool,
    /// ANTI-DOWNGRADE floors: plugin `name` -> minimum acceptable `version`. A floored name must
    /// PROVE (via a trusted signature over a manifest at/above the floor) that it meets the floor;
    /// anything else is a hard reject no opt-in flag can relax. Applies to first- and third-party
    /// alike, beside the automatic high-water floor.
    pub min_versions: BTreeMap<String, String>,
    /// Under a FIPS crypto backend, fail closed on non-FIPS or unverified plugins (`true`) instead
    /// of admitting them with compliance warnings (`false`). This struct defaults to `false`; the configuration reader settles an absent `plugins.trust.fips_strict` as `true` on a FIPS backend.
    pub fips_strict: bool,
    /// Plugin identities/aliases classified as `known_non_fips`, mapped to operator-facing
    /// reasons (supplied by distribution metadata or test policy).
    pub known_non_fips: BTreeMap<String, String>,
}

#[derive(Clone, Debug)]
pub struct PublisherKey {
    pub key: VerifyingKey,
    pub revoked: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublisherMlDsa65Key {
    pub key: Box<[u8; crypto::mldsa65::PUBLIC_KEY_LEN]>,
    pub revoked: bool,
}

#[derive(Clone, Debug)]
pub struct PublisherTrust {
    pub plugins: BTreeSet<String>,
    pub keys: Vec<PublisherKey>,
    pub mldsa65_keys: Vec<PublisherMlDsa65Key>,
}

pub use crate::metadata::rows::Verification;

/// Publisher name, exact allowed artifact names, and (public key hex, revoked) records.
pub type PublisherInput<'a> = (&'a str, &'a [String], Vec<(&'a str, bool)>);

/// A `plugins:` block's trust facts, as plain data: what [`TrustPolicy::from_config`] resolves.
#[derive(Debug, Clone, Copy)]
pub struct TrustInput<'a> {
    /// Scoped configured publisher keys, including explicit revoked keys.
    pub publishers: &'a [PublisherInput<'a>],
    /// `plugins.trust.allow_untrusted`.
    pub allow_untrusted: bool,
    /// `plugins.min_versions`: per-name anti-downgrade floors, first- and third-party alike.
    pub min_versions: &'a BTreeMap<String, String>,
    /// The runtime per-name first-party floor overrides (explicit rollback pins).
    pub first_party_floors: &'a BTreeMap<String, String>,
    /// Carried for diagnostics only; NOT a floor.
    pub binary_version: &'a str,
}

impl TrustPolicy {
    pub fn from_config(i: TrustInput<'_>) -> Result<Self, String> {
        Self::from_config_with_roots(i, option_env!("BUSBAR_RELEASE_PUBKEY"))
    }

    fn from_config_with_roots(i: TrustInput<'_>, spec: Option<&str>) -> Result<Self, String> {
        let first_party_keys = configured_roots(spec)?;
        let mut publishers = BTreeMap::new();
        let mut public_keys = BTreeSet::new();
        let mut mldsa65_public_keys = BTreeSet::new();
        for (name, allowed, configured_keys) in i.publishers {
            if *name == FIRST_PARTY_PUBLISHER {
                return Err(format!(
                    "plugins.trust.publishers['{name}']: the publisher name '{FIRST_PARTY_PUBLISHER}' \
                     is reserved for busbar's embedded release key and cannot be configured"
                ));
            }
            if !valid_name(name) || publishers.contains_key(*name) {
                return Err(format!(
                    "plugins.trust.publishers['{name}']: invalid or duplicate publisher name"
                ));
            }
            let mut plugins = BTreeSet::new();
            for plugin in *allowed {
                if !valid_name(plugin) || !plugins.insert(plugin.clone()) {
                    return Err(format!("plugins.trust.publishers['{name}']: invalid or duplicate allowed plugin name"));
                }
            }
            if plugins.is_empty() || configured_keys.is_empty() {
                return Err(format!(
                    "plugins.trust.publishers['{name}']: plugins and keys must be nonempty"
                ));
            }
            let mut keys = Vec::new();
            let mut mldsa65_keys = Vec::new();
            for (public_key, revoked) in configured_keys {
                if let Some(hex_key) = public_key.trim().strip_prefix("mldsa65:") {
                    let parsed = crate::release_trust::wire::mldsa65_from_hex_guarded(
                        &Verifier::unrestricted(),
                        hex_key,
                    )
                    .map_err(|e| format!("plugins.trust.publishers['{name}']: {e}"))?;
                    let ReleaseKey::MlDsa65(key) = parsed else {
                        unreachable!("mldsa65_from_hex_guarded returns ReleaseKey::MlDsa65");
                    };
                    let fingerprint = crypto::sha256(key.as_slice());
                    if !mldsa65_public_keys.insert(fingerprint) {
                        return Err(format!(
                            "plugins.trust.publishers['{name}']: ML-DSA-65 public key is already configured"
                        ));
                    }
                    mldsa65_keys.push(PublisherMlDsa65Key {
                        key,
                        revoked: *revoked,
                    });
                } else {
                    let key = public_key_from_hex(public_key)
                        .map_err(|e| format!("plugins.trust.publishers['{name}']: {e}"))?;
                    if key.is_weak() || ReleaseKey::Ed25519(key).retired_reason().is_some() {
                        return Err(format!(
                            "plugins.trust.publishers['{name}']: weak or retired public key"
                        ));
                    }
                    if !public_keys.insert(key.to_bytes()) {
                        return Err(format!(
                            "plugins.trust.publishers['{name}']: public key is already configured"
                        ));
                    }
                    keys.push(PublisherKey {
                        key,
                        revoked: *revoked,
                    });
                }
            }
            if keys.is_empty() {
                return Err(format!(
                    "plugins.trust.publishers['{name}']: at least one classical ed25519 key is required"
                ));
            }
            publishers.insert(
                name.to_string(),
                PublisherTrust {
                    plugins,
                    keys,
                    mldsa65_keys,
                },
            );
        }
        Ok(TrustPolicy {
            first_party_key: first_party_keys.iter().find_map(|root| match &root.key {
                ReleaseKey::Ed25519(key) => Some(*key),
                ReleaseKey::P256(_) | ReleaseKey::MlDsa65(_) => None,
            }),
            first_party_keys,
            revoked: revoked_digests(),
            release_keys_floor: 0,
            release_clock: None,
            release_enforce_expiry: false,
            binary_version: i.binary_version.to_string(),
            first_party_floors: i.first_party_floors.clone(),
            first_party_high_water: BTreeMap::new(),
            publishers,
            allow_untrusted: i.allow_untrusted,
            min_versions: i.min_versions.clone(),
            fips_strict: false,
            known_non_fips: BTreeMap::new(),
        })
    }

    /// Classifies `plugin` (canonical name, alias, or former name) as `known_non_fips` with
    /// `reason`.
    #[must_use]
    pub fn with_known_non_fips(
        mut self,
        plugin: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        self.known_non_fips.insert(plugin.into(), reason.into());
        self
    }
}

/// The verdict for one plugin artifact that MAY proceed to load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Verdict {
    /// A valid signature from a trusted key. `first_party` distinguishes the embedded busbar key
    /// from an allowlisted third-party publisher (display + logging).
    Trusted {
        publisher: String,
        first_party: bool,
    },
    /// Not trusted, but an EXPLICIT opt-in flag permits proceeding - the caller should log a
    /// warning naming `reason`.
    Allowed { reason: String, allow: AllowReason },
}

pub fn kind_restart_default(kind: &str) -> bool {
    !matches!(kind, "hook" | "auth")
}

/// WHY a plugin was rejected — a STRUCTURED discriminant, so consumers (e.g. the `--list-plugins`
/// signature column) can label the outcome WITHOUT substring-matching the human-readable `reason`.
/// The former text match was itself a defect: the reason string embeds plugin-author-controlled bytes
/// (`manifest.publisher`), so a crafted publisher like `"anti-downgrade-bypass"` could make the reason
/// contain `"anti-downgrade"` and mislabel an unknown-publisher reject as "trusted (below floor)".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectKind {
    /// Verification authority or provider unavailable; no policy allowance applies.
    VerificationUnavailable,
    /// A pinned anti-downgrade floor (first-party automatic OR configured `min_versions`) was not met
    /// by an artifact that DID prove trust (labeled "trusted (below floor)"). Reserved for trusted
    /// artifacts: an UNTRUSTED artifact carrying a floored name is [`RejectKind::UntrustedFloored`], so
    /// this never mislabels an unsigned/unknown-publisher artifact as trusted.
    AntiDowngrade,
    /// A floored (`min_versions`) name whose artifact could NOT prove trust (unsigned/tampered/unknown
    /// publisher). Still a HARD reject the floor forbids relaxing — the floor requires trusted proof, so
    /// a stripped-signature copy cannot launder a downgrade past it even with `allow_untrusted`/
    /// `allow_untrusted` set. Distinct from [`RejectKind::AntiDowngrade`] SOLELY so the display label
    /// reflects the real (untrusted) trust state instead of "trusted (below floor)".
    UntrustedFloored,
    /// No signature at all (or a first-party manifest in a build with no embedded key) and
    /// `allow_untrusted` is off.
    Unsigned,
    /// A signature was PRESENT but failed verification against a held key, and `allow_untrusted` is
    /// off — distinct from [`RejectKind::Unsigned`] for display purposes only.
    Tampered,
    /// A publisher has no configured verification authority and the untrusted opt-in is off.
    UnknownPublisher,
    /// A configured publisher has no operator authority for this artifact name.
    PublisherScope,
    /// An older build of a plugin whose newer build is in the same directory (the registry's
    /// supersede pass): not loaded, the newer build is.
    Superseded,
    /// A first-party manifest signed by a RETIRED release key ([`RETIRED_RELEASE_KEYS`]) the
    /// operator does not name under `plugins.trust.publishers`, whatever `allow_untrusted` says.
    RetiredKey,
    /// An authenticated artifact or signer was revoked; no trust opt-in can admit it.
    Revoked,
    /// Not busbar's own verified release, on a crypto backend that admits no external plugin
    /// (`busbar_crypto::EXTERNAL_PLUGINS == false`, a FIPS build). No trust opt-in or allowlisted
    /// publisher admits it (`backend_admission`).
    ExternalCrypto,
    /// Busbar's own verified release, on a crypto backend that admits no external plugin, whose
    /// release seal does not attest that the crypto-graph and fips-verify gates ran for it for
    /// this backend (#260). No trust opt-in admits it; a release re-signed with the gate claim
    /// does (`backend_admission`).
    CryptoUnattested,
}

impl RejectKind {
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::VerificationUnavailable => "verification_unavailable",
            Self::AntiDowngrade => "anti_downgrade",
            Self::UntrustedFloored => "untrusted_floored",
            Self::Unsigned => "unsigned",
            Self::Tampered => "tampered",
            Self::UnknownPublisher => "unknown_publisher",
            Self::PublisherScope => "publisher_scope",
            Self::Superseded => "superseded",
            Self::RetiredKey => "retired_key",
            Self::Revoked => "revoked",
            Self::ExternalCrypto => "external_crypto",
            Self::CryptoUnattested => "crypto_unattested",
        }
    }
}

/// Trust failure. The posture forbids loading this plugin; the message is safe to surface. `kind` is
/// the structured category (the authority for any label/column); `reason` is the human message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejected {
    pub reason: String,
    pub kind: RejectKind,
    /// Named roots tried when a first-party signature or seal could not be verified.
    pub trusted_keys: Vec<String>,
}

impl Rejected {
    fn from_verification(error: VerificationError<Self>) -> Self {
        match error {
            VerificationError::Refused(error) => error,
            VerificationError::Unavailable(error) => {
                Self::new(RejectKind::VerificationUnavailable, error.to_string())
            }
        }
    }
    fn new(kind: RejectKind, reason: String) -> Self {
        Rejected {
            reason,
            kind,
            trusted_keys: Vec::new(),
        }
    }
}

impl std::fmt::Display for Rejected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "plugin rejected: {}", self.reason)
    }
}
impl std::error::Error for Rejected {}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hash = crypto::Sha256::new();
    hash.update(bytes);
    hex::encode(hash.finish())
}

pub fn canonical_manifest_bytes(m: &Manifest) -> Vec<u8> {
    // Exhaustive destructuring makes a new manifest field a compile-time decision here.
    let Manifest {
        name,
        alias,
        kind,
        version,
        publisher,
        abi_version,
        sha256,
        signature: _,
        mldsa65_signature: _,
        description,
        homepage,
        license,
        needs,
        settings_schema,
        schema_derived,
        host,
        declares,
        statement,
        former_names,
    } = m;
    let mut sorted = BTreeMap::new();
    macro_rules! insert_fields {
        ($($field:ident),+) => {$(
            sorted.insert(stringify!($field), json::to_value($field).expect("manifest field is serializable"));
        )+};
    }
    insert_fields!(
        name,
        alias,
        kind,
        version,
        publisher,
        abi_version,
        sha256,
        description,
        homepage,
        license,
        needs,
        schema_derived
    );
    if host.is_some() {
        insert_fields!(host);
    }
    if settings_schema.is_some() {
        insert_fields!(settings_schema);
    }
    if !declares.is_empty() {
        insert_fields!(declares);
    }
    if statement.is_some() {
        insert_fields!(statement);
    }
    if !former_names.is_empty() {
        insert_fields!(former_names);
    }
    json::to_vec(&sorted).expect("canonical manifest serializes")
}

pub fn sign(key: &SigningKey, mut manifest: Manifest, artifact: &[u8]) -> Manifest {
    manifest.sha256 = sha256_hex(artifact);
    manifest.signature = String::new();
    let sig = key.sign(&canonical_manifest_bytes(&manifest));
    manifest.signature = hex::encode(sig.to_bytes());
    manifest
}

/// Domain-separated message bytes co-signed by ML-DSA-65 for a third-party plugin manifest.
#[must_use]
pub fn mldsa65_manifest_preimage(manifest: &Manifest) -> Vec<u8> {
    let canonical = canonical_manifest_bytes(manifest);
    let mut msg = Vec::with_capacity(MANIFEST_MLDSA65_DOMAIN.len() + canonical.len());
    msg.extend_from_slice(MANIFEST_MLDSA65_DOMAIN);
    msg.extend_from_slice(&canonical);
    msg
}

/// Co-sign a third-party plugin manifest with FIPS 204 ML-DSA-65 alongside its Ed25519 signature.
pub fn cosign_mldsa65(
    key: &crypto::mldsa65::SigningKey,
    mut manifest: Manifest,
) -> Result<Manifest, crypto::Error> {
    manifest.mldsa65_signature = None;
    let sig = key.sign(&mldsa65_manifest_preimage(&manifest))?;
    manifest.mldsa65_signature = Some(hex::encode(sig));
    Ok(manifest)
}

/// Make a real release chain for test fixtures; no admission bypass is involved.
#[cfg(any(test, feature = "test-support"))]
pub fn seal_test_artifact(root: &SigningKey, manifest: Manifest, artifact: &[u8]) -> Manifest {
    seal_test_artifact_at_keys_version(root, manifest, artifact, 1)
}

/// [`seal_test_artifact`] whose keys document carries `keys_version`, for a fixture that runs under a
/// non-zero `release_keys_floor`.
#[cfg(any(test, feature = "test-support"))]
pub fn seal_test_artifact_at_keys_version(
    root: &SigningKey,
    mut manifest: Manifest,
    artifact: &[u8],
    keys_version: u64,
) -> Manifest {
    use crate::release_trust::{
        wire, KeysDoc, Role, Target, TargetsDoc, PLUGINS_ROLE, PLUGIN_TARGET,
    };
    let signer = SigningKey::from_bytes(&[197; 32]);
    let root_key = ReleaseKey::Ed25519(root.verifying_key());
    let signing_key = ReleaseKey::Ed25519(signer.verifying_key());
    let signer_id = wire::key_id(&signing_key);
    let expires = wire::parse_time("2100-01-01T00:00:00Z").expect("test expiry is valid");
    let keys = KeysDoc {
        version: keys_version,
        expires,
        keys: [(signer_id.clone(), signing_key)].into_iter().collect(),
        roles: [(
            PLUGINS_ROLE.into(),
            Role {
                keyids: vec![signer_id.clone()],
                threshold: 1,
            },
        )]
        .into_iter()
        .collect(),
        ..KeysDoc::default()
    };
    manifest.sha256 = sha256_hex(artifact);
    let canonical = canonical_manifest_bytes(&manifest);
    let targets = TargetsDoc {
        role: PLUGINS_ROLE.into(),
        version: 1,
        expires,
        targets: vec![Target {
            name: manifest.name.clone(),
            version: manifest.version.clone(),
            target: PLUGIN_TARGET.into(),
            sha256: sha256_hex(&canonical),
            length: canonical.len() as u64,
            attest: None,
        }],
    };
    let keys_payload = wire::keys_signed(&keys);
    let keys_bytes = wire::canonical(&keys_payload).expect("test keys canonicalize");
    let keys_envelope = wire::write_envelope(
        &keys_payload,
        &[(
            wire::key_id(&root_key),
            root.sign(&keys_bytes).to_bytes().to_vec(),
        )],
    )
    .expect("test root envelope encodes");
    let targets_payload = wire::targets_signed(&targets);
    let targets_bytes = wire::canonical(&targets_payload).expect("test targets canonicalize");
    let targets_envelope = wire::write_envelope(
        &targets_payload,
        &[(signer_id, signer.sign(&targets_bytes).to_bytes().to_vec())],
    )
    .expect("test signer envelope encodes");
    manifest.signature =
        wire::write_seal(&keys_envelope, &targets_envelope).expect("test seal encodes");
    manifest
}

pub fn public_key_from_hex(s: &str) -> Result<VerifyingKey, String> {
    Verifier::unrestricted()
        .public_key_from_hex(s)
        .map_err(|error| error.to_string())
}

pub(crate) fn public_key_from_hex_guarded(
    verifier: &Verifier<'_>,
    s: &str,
) -> crate::verification::Result<VerifyingKey> {
    let bytes = hex::decode(s.trim()).map_err(|e| format!("public key not valid hex: {e}"))?;
    let arr: [u8; 32] = bytes
        .as_slice()
        .try_into()
        .map_err(|_| format!("public key must be 32 bytes, got {}", bytes.len()))?;
    Verifier::primitive(verifier.crypto.validate_ed25519(&arr)).map_err(invalid_public_key)?;
    let key = VerifyingKey::from_facade(
        Verifier::primitive(verifier.crypto.import_ed25519(&arr)).map_err(invalid_public_key)?,
    );
    Ok(key)
}

/// A refused key keeps its INVALID context; an unavailable backend stays unavailable.
fn invalid_public_key(
    error: crate::verification::VerificationError<String>,
) -> crate::verification::VerificationError<String> {
    match error {
        crate::verification::VerificationError::Refused(text) => {
            crate::verification::VerificationError::Refused(format!(
                "invalid ed25519 public key: {text}"
            ))
        }
        unavailable => unavailable,
    }
}

/// Why [`first_party_signer_for`] named no key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FirstPartyUnverified {
    /// Verification could not be performed; never an invalid-proof allowance.
    Unavailable(crypto::verification::Failure),
    /// The library does not match the manifest, or the signature is malformed: the message.
    Malformed(String),
    /// A well-formed signature that verifies against none of the keys: the id of every key tried.
    NoKey { trusted_keys: Vec<String> },
    /// The manifest carries a RELEASE SEAL ([`crate::release_trust`]) whose chain does not hold:
    /// the refusal, and the id of every root key this build trusts.
    Release {
        refusal: Box<crate::release_trust::SealRefusal>,
        trusted_keys: Vec<String>,
    },
}

impl FirstPartyUnverified {
    #[must_use]
    pub fn trusted_keys(&self) -> &[String] {
        match self {
            FirstPartyUnverified::Malformed(_) | FirstPartyUnverified::Unavailable(_) => &[],
            FirstPartyUnverified::NoKey { trusted_keys }
            | FirstPartyUnverified::Release { trusted_keys, .. } => trusted_keys,
        }
    }

    #[must_use]
    pub fn naming_trusted_keys(&self) -> String {
        match self {
            FirstPartyUnverified::Unavailable(error) => error.to_string(),
            FirstPartyUnverified::Malformed(reason) => reason.clone(),
            FirstPartyUnverified::NoKey { trusted_keys } => format!(
                "signature verifies against none of this build's first-party keys [{}]",
                trusted_keys.join(", ")
            ),
            FirstPartyUnverified::Release { .. } => self.to_string(),
        }
    }
}

impl std::fmt::Display for FirstPartyUnverified {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            FirstPartyUnverified::Unavailable(error) => error.fmt(f),
            FirstPartyUnverified::Malformed(reason) => f.write_str(reason),
            FirstPartyUnverified::NoKey { .. } => f.write_str("signature does not verify"),
            FirstPartyUnverified::Release { refusal, .. } => {
                write!(f, "release seal refused ({}): {refusal}", refusal.code())
            }
        }
    }
}

pub fn first_party_signer_for<'k>(
    manifest: &Manifest,
    bytes: &[u8],
    keys: &'k [FirstPartyKey],
    checks: crate::release_trust::Checks,
    target: &str,
) -> Result<&'k FirstPartyKey, FirstPartyUnverified> {
    Verifier::unrestricted()
        .first_party_signer_for(manifest, bytes, keys, checks, target)
        .map_err(|error| match error {
            VerificationError::Refused(error) => error,
            VerificationError::Unavailable(error) => FirstPartyUnverified::Unavailable(error),
        })
}

pub(crate) fn first_party_signer_evidence<'k>(
    verifier: &Verifier<'_>,
    manifest: &Manifest,
    bytes: &[u8],
    keys: &'k [FirstPartyKey],
    checks: crate::release_trust::Checks,
    target: &str,
) -> crate::verification::Result<
    (&'k FirstPartyKey, crate::release_trust::Verified),
    FirstPartyUnverified,
> {
    if manifest.mldsa65_signature.is_some() {
        return Err(FirstPartyUnverified::Malformed(
            "first-party manifests must not carry mldsa65_signature; ML-DSA-65 co-signatures belong inside the release seal".into(),
        ).into());
    }
    if let Some(seal) = crate::release_trust::wire::read_seal(&manifest.signature) {
        return first_party_sealed(verifier, manifest, bytes, keys, checks, seal, target);
    }
    Err(FirstPartyUnverified::Malformed(
        "Busbar artifacts require a release seal; embedded roots sign keys documents, not artifacts".into(),
    ).into())
}

fn first_party_sealed<'k>(
    verifier: &Verifier<'_>,
    manifest: &Manifest,
    bytes: &[u8],
    keys: &'k [FirstPartyKey],
    checks: crate::release_trust::Checks,
    seal: Result<crate::release_trust::wire::SealBytes, String>,
    target: &str,
) -> crate::verification::Result<
    (&'k FirstPartyKey, crate::release_trust::Verified),
    FirstPartyUnverified,
> {
    use crate::release_trust::{Seal, SealRefusal};
    let trusted_keys = || keys.iter().map(|k| k.id.clone()).collect::<Vec<_>>();
    let lib_sha256 = verifier
        .sha256_hex(bytes)
        .map_err(|error| error.map_refused(FirstPartyUnverified::Malformed))?;
    if lib_sha256 != manifest.sha256.to_ascii_lowercase() {
        return Err(FirstPartyUnverified::Malformed(
            "library hash does not match the manifest".to_string(),
        )
        .into());
    }
    let (keys_doc, targets_doc) = seal.map_err(|why| FirstPartyUnverified::Release {
        refusal: Box::new(SealRefusal::Malformed {
            doc: "release seal",
            why,
        }),
        trusted_keys: trusted_keys(),
    })?;
    verify_bound_release(
        verifier,
        manifest,
        &lib_sha256,
        keys,
        checks,
        crate::release_trust::ReleaseDocuments::Encoded(Seal {
            keys: &keys_doc,
            targets: &targets_doc,
        }),
        target,
    )
}

fn verify_bound_release<'k>(
    verifier: &Verifier<'_>,
    manifest: &Manifest,
    lib_sha256: &str,
    keys: &'k [FirstPartyKey],
    checks: crate::release_trust::Checks,
    documents: crate::release_trust::ReleaseDocuments<'_>,
    target: &str,
) -> crate::verification::Result<
    (&'k FirstPartyKey, crate::release_trust::Verified),
    FirstPartyUnverified,
> {
    use crate::release_trust::Subject;
    let trusted_keys = || keys.iter().map(|k| k.id.clone()).collect::<Vec<_>>();
    let canonical = verifier
        .sha256_hex(&canonical_manifest_bytes(manifest))
        .map_err(|error| error.map_refused(FirstPartyUnverified::Malformed))?;
    let verified = crate::release_trust::verify_release_guarded(
        verifier,
        keys,
        documents,
        Subject {
            name: &manifest.name,
            version: &manifest.version,
            target,
            sha256: &canonical,
            lib_sha256,
        },
        checks,
    )
    .map_err(|error| {
        error.map_refused(|refusal| FirstPartyUnverified::Release {
            refusal: Box::new(refusal),
            trusted_keys: trusted_keys(),
        })
    })?;
    Ok((
        keys.iter()
            .find(|k| k.id == verified.root)
            .expect("the vouching root is one of `keys`"),
        verified,
    ))
}

fn publisher_signature(manifest: &Manifest) -> crate::verification::Result<[u8; 64]> {
    let sig = hex::decode(&manifest.signature).map_err(|e| format!("signature not hex: {e}"))?;
    sig.as_slice()
        .try_into()
        .map_err(|_| "signature must be 64 bytes".into())
}

fn publisher_mldsa65_signature(manifest: &Manifest) -> crate::verification::Result<Vec<u8>> {
    let raw = manifest
        .mldsa65_signature
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or("mldsa65_signature is missing")?;
    let sig = hex::decode(raw).map_err(|e| format!("mldsa65_signature not hex: {e}"))?;
    if sig.len() != crypto::mldsa65::SIGNATURE_LEN {
        return Err(format!(
            "mldsa65_signature must be {} bytes, got {}",
            crypto::mldsa65::SIGNATURE_LEN,
            sig.len()
        )
        .into());
    }
    Ok(sig)
}

#[cfg(any(test, feature = "test-support"))]
fn signature_ok_guarded(
    verifier: &Verifier<'_>,
    manifest: &Manifest,
    bytes: &[u8],
    key: &VerifyingKey,
) -> crate::verification::Result<()> {
    if verifier.sha256_hex(bytes)? != manifest.sha256.to_ascii_lowercase() {
        return Err("library hash does not match the manifest".into());
    }
    let signature = publisher_signature(manifest)?;
    if verifier
        .verify(
            &ReleaseKey::Ed25519(*key),
            &canonical_manifest_bytes(manifest),
            &signature,
        )
        .map_err(VerificationError::Unavailable)?
    {
        Ok(())
    } else {
        Err("signature does not verify".into())
    }
}

/// `have` ≥ `floor` by SemVer 2.0 precedence (the one comparator, DES-359 r3 L11); an empty floor is no floor.
pub fn version_at_least(have: &str, floor: &str) -> bool {
    crate::metadata::semver::version_at_least(have, floor)
}

fn floor_note(floor: &str, authored: bool) -> &'static str {
    let valid = if authored {
        floor.is_empty() || crate::metadata::semver::valid_authored(floor)
    } else {
        // Readable stored floors compare equal to themselves, even with legacy suffixes.
        version_at_least(floor, floor)
    };
    if valid {
        ""
    } else {
        " — NOTE: this floor is not a valid MAJOR.MINOR.PATCH version (no leading 'v', e.g. \
         '1.6.0'), so nothing can satisfy it. An unparsable floor used to read as 0.0.0, which \
         every version satisfies, silently disarming this control; it now refuses instead. Fix or \
         remove the entry."
    }
}

pub fn valid_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

pub fn valid_semver(v: &str) -> bool {
    crate::metadata::plugin::valid_semver(v)
}

pub fn validate_structure(
    m: &Manifest,
    lib_bytes: &[u8],
    supported_abi: &dyn Fn(&str) -> Option<u32>,
    host_identity: &str,
) -> Result<(), String> {
    Verifier::unrestricted()
        .validate_structure(m, lib_bytes, supported_abi, host_identity)
        .map_err(|error| error.to_string())
}

pub(crate) fn validate_structure_guarded(
    verifier: &Verifier<'_>,
    m: &Manifest,
    lib_bytes: &[u8],
    supported_abi: &dyn Fn(&str) -> Option<u32>,
    host_identity: &str,
) -> crate::verification::Result<()> {
    let native = native_stamp(lib_bytes)?;
    let statement = validate_identity_for(m, host_identity, native.is_some())?;
    if m.sha256.len() != 64 || !m.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(format!("manifest sha256 '{}' is not a 64-char hex digest", m.sha256).into());
    }
    if verifier.sha256_hex(lib_bytes)? != m.sha256.to_ascii_lowercase() {
        return Err(
            "library bytes do not match the manifest sha256 (integrity failure)"
                .to_string()
                .into(),
        );
    }
    match native {
        Some(stamp) => {
            validate_native_manifest(m, &stamp, statement).map_err(VerificationError::Refused)
        }
        None => validate_abi(m, supported_abi).map_err(VerificationError::Refused),
    }
}

pub fn validate_identity(m: &Manifest, host_identity: &str) -> Result<(), String> {
    validate_identity_for(m, host_identity, false).map(|_| ())
}

/// Classify the actual image bytes, never a manifest claim. A broken native stamp is not legacy.
pub fn native_stamp(bytes: &[u8]) -> Result<Option<busbar_plugin_sdk::stamp::Stamp>, String> {
    match crate::scan::stamp(bytes) {
        Ok(stamp) => Ok(Some(stamp)),
        Err(crate::scan::StampScanErr::Missing) => Ok(None),
        Err(error) => Err(error.refusal().to_string()),
    }
}

/// Whether the image's own stamp declares external cryptography, as [`evaluate_with_fips`] takes it.
#[must_use]
pub fn declares_external_crypto(bytes: &[u8]) -> bool {
    matches!(native_stamp(bytes), Ok(Some(stamp)) if crate::scan::text(&stamp.crypto) == "external")
}

fn validate_native_manifest(
    m: &Manifest,
    stamp: &busbar_plugin_sdk::stamp::Stamp,
    statement: Option<(Vec<u8>, rendering::Read)>,
) -> Result<(), String> {
    let kind = busbar_plugin_sdk::types::KindCode::from_raw(stamp.kind)
        .ok_or("native stamp names an unknown kind")?;
    if m.name != crate::scan::text(&stamp.name)
        || m.version != crate::scan::text(&stamp.version)
        || m.kind != crate::kind_word(kind)
    {
        return Err("native manifest name/version/kind must match its validated stamp".into());
    }
    let current = busbar_plugin_sdk::versions::abi_of(kind);
    if m.abi_version != stamp.kind_abi || stamp.kind_abi != current {
        return Err(format!(
            "native manifest abi_version {} and stamp kind_abi {} must both be the current native ABI v{current} for kind '{}' - {}",
            m.abi_version, stamp.kind_abi, m.kind, crate::REBUILD
        ));
    }
    if m.settings_schema.is_some()
        || m.schema_derived
        || m.declares != Declares::default()
        || m.needs != HookNeeds::default()
    {
        return Err(
            "native operational metadata belongs to the signed image, not legacy manifest fields"
                .into(),
        );
    }
    // A native statement states nothing the image does not: it must be exactly the native
    // rendering of this stamp and of the schema it carries. The loader holds that schema to the
    // image's own describe when it admits the image.
    if let Some((bytes, stated)) = statement {
        let own = native_statement(stamp, &stated.settings_schema.bytes)?;
        if bytes != own {
            return Err(
                "native manifest statement is not the native rendering of its validated stamp"
                    .into(),
            );
        }
    }
    Ok(())
}

/// THE NATIVE STATEMENT RENDERING: the canonical Statement rendering
/// ([`crate::metadata::rendering`]) of a native (MIN-3) image whose verified stamp is
/// `stamp` and whose describe states the settings schema `schema` (public JSON; empty when the
/// describe states none). Name, version, kind and kind ABI are the stamp's; what the native ABI
/// does not state (sections, claims, needs, families, secret references, extensions, answers) is
/// rendered empty, never guessed, and `max_inflight` is zero (the host bounds in-flight calls).
/// The pack command signs it; validation and admission rebuild it and compare byte for byte.
///
/// # Errors
/// A field does not fit the rendering.
pub fn native_statement(
    stamp: &busbar_plugin_sdk::stamp::Stamp,
    schema: &[u8],
) -> Result<Vec<u8>, String> {
    use crate::metadata::rendering::{write, Read, ReadBlob};
    let blob = |fmt: u32, bytes: &[u8]| ReadBlob {
        fmt,
        flags: 0,
        bytes: bytes.to_vec(),
    };
    let settings_schema = if schema.is_empty() {
        blob(crate::metadata::BLOB_ABSENT, &[])
    } else {
        blob(crate::metadata::BLOB_JSON, schema)
    };
    let stated = Read {
        mechanism_version: crate::metadata::versions::MECHANISM.raw(),
        kind: stamp.kind,
        kind_abi: stamp.kind_abi,
        max_inflight: 0,
        name: crate::scan::text(&stamp.name).to_owned(),
        version: crate::scan::text(&stamp.version).to_owned(),
        families: Vec::new(),
        diag_ids: Vec::new(),
        kind_tail_size: 0,
        kind_tail: Vec::new(),
        extensions: blob(crate::metadata::BLOB_ABSENT, &[]),
        secret_refs: Vec::new(),
        settings_schema,
        marks: 0,
        mark_words: Vec::new(),
        rewrites: Vec::new(),
        sections: Vec::new(),
        needs: Vec::new(),
        target_from: String::new(),
        trust_from: String::new(),
        answers: Vec::new(),
        claims: Vec::new(),
        measurement_classes: Vec::new(),
    };
    write(&stated).map_err(|e| format!("native Statement {} does not render", e.what))
}

fn validate_identity_for(
    m: &Manifest,
    host_identity: &str,
    native: bool,
) -> Result<Option<(Vec<u8>, rendering::Read)>, String> {
    const NATIVE_FORMER_NAMES_ERROR: &str = "native former_names must contain the alias exactly once and at most eight words of at most 64 bytes";

    if !valid_name(&m.name) {
        return Err(format!(
            "manifest name '{}' is not a valid plugin name (lowercase [a-z0-9-]+)",
            m.name
        ));
    }
    if !valid_name(&m.alias) {
        return Err(format!(
            "manifest alias '{}' is not a valid plugin alias (lowercase [a-z0-9-]+)",
            m.alias
        ));
    }
    if native && m.former_names.len() > 8 {
        return Err(NATIVE_FORMER_NAMES_ERROR.into());
    }
    let mut former_names = BTreeSet::new();
    for former in &m.former_names {
        if !valid_name(former) {
            return Err(format!(
                "manifest former name '{former}' is not a valid plugin name (lowercase [a-z0-9-]+)"
            ));
        }
        if *former == m.name
            || (!native && *former == m.alias)
            || !former_names.insert(former.as_str())
        {
            return Err(format!(
                "manifest former name '{former}' repeats another name of the plugin"
            ));
        }
    }
    if native
        && (m.former_names.iter().any(|name| name.len() > 64)
            || (m.alias != m.name && !former_names.contains(m.alias.as_str())))
    {
        return Err(NATIVE_FORMER_NAMES_ERROR.into());
    }
    if !KNOWN_KINDS.contains(&m.kind.as_str()) {
        return Err(format!(
            "manifest kind '{}' is not one of {KNOWN_KINDS:?}",
            m.kind
        ));
    }
    if m.declares.disk && m.kind != "secret" {
        return Err(format!(
            "manifest kind '{}' declares a disk need; only a `kind: secret` source may (THE DESIGN \
             §11.11 R4: the store and the export sink reach the disk lane through their host \
             services, and no other kind claims the exception)",
            m.kind
        ));
    }
    if !valid_semver(&m.version) {
        return Err(format!(
            "manifest version '{}' is not a semver version (MAJOR.MINOR.PATCH)",
            m.version
        ));
    }
    if m.publisher.trim().is_empty() {
        return Err("manifest publisher is empty".to_string());
    }

    let statement = m.checked_statement()?;

    if let Some(host) = m.host.as_deref() {
        if host != host_identity {
            return Err(format!(
                "manifest host '{host}' does not match this binary's host '{host_identity}' - \
                 refusing to load a plugin packaged for a different product (same plugin kind \
                 strings can carry incompatible payload contracts across hosts)"
            ));
        }
    }
    Ok(statement)
}

pub fn validate_abi(
    m: &Manifest,
    supported_abi: &dyn Fn(&str) -> Option<u32>,
) -> Result<(), String> {
    // Exactly one version per kind (LINT-RULES R21): never a range or a set.
    match supported_abi(&m.kind) {
        Some(version) if m.abi_version == version => Ok(()),
        Some(version) => {
            let rebuild = format!(" — {}", crate::REBUILD);
            Err(format!(
                "manifest abi_version {} is not supported for kind '{}' by this binary (it loads \
                 v{version} only){rebuild}",
                m.abi_version, m.kind
            ))
        }
        None => Err(format!(
            "kind '{}' has no supported abi_version in this binary",
            m.kind
        )),
    }
}

/// Whether the linked crypto backend admits a dropped-in plugin that is not busbar's own release:
/// `busbar_crypto::EXTERNAL_PLUGINS`, the backend's required compile-time answer (IF §5.2 round
/// 13; `false` in a FIPS build, CRYPTO-SEAM §9 "no external"). It is the whole gate: no operator
/// switch, no config key, and no field a plugin states (a stamp's own crypto claim never admits; it
/// only refuses, under `fips_strict`).
fn backend_admits_external() -> bool {
    crypto::EXTERNAL_PLUGINS && !fips_backend_selected()
}

#[cfg(any(test, feature = "test-support"))]
fn fips_backend_selected() -> bool {
    FIPS_BACKEND_GUARDS.with(|active| active.get() != 0)
}

#[cfg(not(any(test, feature = "test-support")))]
const fn fips_backend_selected() -> bool {
    false
}

/// The linked crypto backend's name (`busbar_crypto::BACKEND`), the one a release attests its
/// gates for. Under the `FipsBackend` test seam it is the FIPS backend's name, `fips`.
fn selected_backend() -> &'static str {
    if fips_backend_selected() {
        "fips"
    } else {
        crypto::BACKEND
    }
}

/// Whether the active process crypto backend is running in FIPS mode (`!EXTERNAL_PLUGINS`,
/// `VALIDATED_MODE`, or the thread-local [`FipsBackend`] test guard).
#[must_use]
pub fn is_fips_active() -> bool {
    !backend_admits_external() || crypto::VALIDATED_MODE
}

fn fips_note(status: FipsStatus, why: std::fmt::Arguments<'_>) -> FipsClassification {
    FipsClassification {
        status,
        reason: Some(format!("engine is running in FIPS mode; {why}")),
    }
}

/// The classification that holds whatever the trust verdict: a known non-FIPS plugin, or one whose
/// stamp declares external cryptography.
fn classify_stated(
    manifest: &Manifest,
    known_non_fips: &BTreeMap<String, String>,
    external_crypto_stamp: bool,
) -> Option<FipsClassification> {
    let name = &manifest.name;
    if let Some(why) = known_non_fips_reason(manifest, known_non_fips) {
        return Some(fips_note(
            FipsStatus::KnownNonFips,
            format_args!("plugin '{name}' ({why})"),
        ));
    }
    external_crypto_stamp.then(|| {
        fips_note(
            FipsStatus::Unverified,
            format_args!("plugin '{name}' {EXTERNAL_CRYPTO}"),
        )
    })
}

const EXTERNAL_CRYPTO: &str =
    "declares external cryptography and is not verified as FIPS-compliant";

fn known_non_fips_reason<'a>(
    manifest: &Manifest,
    known: &'a BTreeMap<String, String>,
) -> Option<&'a str> {
    lookup_known_non_fips(
        &manifest.name,
        &manifest.alias,
        &manifest.former_names,
        known,
    )
}

/// Classifies a plugin's FIPS compliance tier when FIPS mode is active (`None` on non-FIPS builds).
#[must_use]
pub fn classify_fips(
    manifest: &Manifest,
    verdict: &Verdict,
    attest: Option<&crate::release_trust::Attest>,
    known_non_fips: &BTreeMap<String, String>,
    external_crypto_stamp: bool,
) -> Option<FipsClassification> {
    if !is_fips_active() {
        return None;
    }
    let stated = classify_stated(manifest, known_non_fips, external_crypto_stamp);
    if stated.is_some() {
        return stated;
    }
    let name = &manifest.name;
    let unverified = |why: std::fmt::Arguments<'_>| fips_note(FipsStatus::Unverified, why);
    Some(match verdict {
        Verdict::Trusted {
            first_party: true, ..
        } => match crate::release_trust::fips_attested(attest, selected_backend()) {
            Ok(()) => FipsClassification {
                status: FipsStatus::FipsVerified,
                reason: None,
            },
            Err(missing) => unverified(format_args!(
                "first-party plugin '{name}' cannot be verified as FIPS-compliant ({missing})"
            )),
        },
        Verdict::Trusted { publisher, .. } => unverified(format_args!(
            "third-party plugin '{name}' (publisher '{publisher}') cannot be verified as \
             FIPS-compliant"
        )),
        Verdict::Allowed { reason, .. } => unverified(format_args!(
            "plugin '{name}' ({reason}) cannot be verified as FIPS-compliant"
        )),
    })
}

/// Classifies a plugin that failed trust evaluation under an active FIPS backend.
#[must_use]
pub fn classify_rejected_fips(
    manifest: &Manifest,
    known_non_fips: &BTreeMap<String, String>,
    external_crypto_stamp: bool,
) -> FipsClassification {
    classify_stated(manifest, known_non_fips, external_crypto_stamp).unwrap_or_else(|| {
        let name = &manifest.name;
        fips_note(
            FipsStatus::Unverified,
            format_args!("plugin '{name}' cannot be verified as FIPS-compliant"),
        )
    })
}

/// FIPS ADMISSION. A FIPS build reads an absent `plugins.trust.fips_strict` as `true`. When `fips_strict == false` it admits every plugin the trust
/// policy admits (classification/callouts surface on boot, `--validate`, `/info`, `/plugins`, and
/// audit). When `fips_strict == true`, non-FIPS and unverified plugins fail closed cleanly:
/// - known non-FIPS plugins, plugins whose stamp declares external cryptography (busbar's own too,
///   whatever their seal attests) and third-party/unverified plugins refuse [`RejectKind::ExternalCrypto`],
/// - unattested first-party plugins refuse [`RejectKind::CryptoUnattested`],
///
/// while hard trust refusals (`Tampered`, `Revoked`, `RetiredKey`, `PublisherScope`,
/// `AntiDowngrade`, `UntrustedFloored`, `VerificationUnavailable`) retain their own code.
fn backend_admission(
    manifest: &Manifest,
    judged: Result<Verdict, Rejected>,
    attest: Option<&crate::release_trust::Attest>,
    fips_strict: bool,
    known_non_fips: &BTreeMap<String, String>,
    external_crypto_stamp: bool,
) -> Result<Verdict, Rejected> {
    if !is_fips_active() || !fips_strict {
        return judged;
    }
    let stated = external_crypto_stamp.then_some(EXTERNAL_CRYPTO);
    if let Some(why) = known_non_fips_reason(manifest, known_non_fips).or(stated) {
        let should_override = match &judged {
            Ok(_) => true,
            Err(rejected) => matches!(
                rejected.kind,
                RejectKind::Unsigned | RejectKind::UnknownPublisher
            ),
        };
        if should_override {
            let trusted_keys = judged.err().map(|r| r.trusted_keys).unwrap_or_default();
            return Err(Rejected {
                trusted_keys,
                ..Rejected::new(
                    RejectKind::ExternalCrypto,
                    format!(
                        "plugin '{}' version {} cannot load under plugins.trust.fips_strict=true \
                         ({why}). Set plugins.trust.fips_strict=false to admit it with non-FIPS \
                         compliance warnings.",
                        manifest.name, manifest.version
                    ),
                )
            });
        }
        return judged;
    }
    let stands = match &judged {
        Ok(verdict) => matches!(
            verdict,
            Verdict::Trusted {
                first_party: true,
                ..
            }
        ),
        Err(rejected) => !matches!(
            rejected.kind,
            RejectKind::Unsigned | RejectKind::UnknownPublisher
        ),
    };
    if stands {
        if let Ok(Verdict::Trusted {
            first_party: true, ..
        }) = &judged
        {
            let backend = selected_backend();
            if let Err(missing) = crate::release_trust::fips_attested(attest, backend) {
                return Err(Rejected::new(
                    RejectKind::CryptoUnattested,
                    format!(
                        "plugin '{}' version {} is busbar's own release, but {missing}: \
                         plugins.trust.fips_strict=true refuses first-party plugins unless their \
                         release seal attests that the {} gates ran for this backend ('{backend}'). \
                         Install a FIPS-attested release or set plugins.trust.fips_strict=false.",
                        manifest.name,
                        manifest.version,
                        crate::release_trust::FIPS_GATES.join(" and "),
                    ),
                ));
            }
        }
        return judged;
    }
    let (how, trusted_keys) = match judged {
        Ok(Verdict::Trusted { publisher, .. }) => (
            format!("it is signed by third-party publisher '{publisher}'"),
            Vec::new(),
        ),
        Ok(Verdict::Allowed { reason, .. }) => (
            format!("it is admitted only by allow_untrusted ({reason})"),
            Vec::new(),
        ),
        Err(rejected) => (rejected.reason, rejected.trusted_keys),
    };
    Err(Rejected {
        trusted_keys,
        ..Rejected::new(
            RejectKind::ExternalCrypto,
            format!(
                "plugin '{}' version {} is not verified FIPS-compliant, and \
                 plugins.trust.fips_strict=true is enabled: {how}. Install a FIPS-attested \
                 busbar release or set plugins.trust.fips_strict=false.",
                manifest.name, manifest.version
            ),
        )
    })
}

#[cfg(any(test, feature = "test-support"))]
std::thread_local! {
    static FIPS_BACKEND_GUARDS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// TEST SEAM, dev builds only: while the value is held, trust evaluation on this thread answers
/// as a binary linked with a FIPS crypto backend does (`busbar_crypto::EXTERNAL_PLUGINS ==
/// false`). The backend is a `[patch]` swap of the whole build, so a test binary cannot link a
/// second one; this substitutes only the backend's answer. It only ever narrows admission: it
/// can make a software-backend test refuse what a FIPS build refuses, and nothing can make a FIPS
/// build admit more, so a build that unifies `test-support` in still fails closed.
/// The override stays active until the last guard on this thread is dropped. Each guard
/// is bound to the thread that created it.
///
/// ```compile_fail
/// use busbar_artifact_verifier::sign::FipsBackend;
///
/// let guard = FipsBackend::link();
/// std::thread::spawn(move || drop(guard));
/// ```
#[cfg(any(test, feature = "test-support"))]
#[derive(Debug)]
pub struct FipsBackend {
    _thread: std::marker::PhantomData<std::rc::Rc<()>>,
}

#[cfg(any(test, feature = "test-support"))]
impl FipsBackend {
    /// Judge as a FIPS backend on this thread until the value is dropped.
    #[must_use]
    pub fn link() -> Self {
        FIPS_BACKEND_GUARDS.with(|active| {
            let next = active.get().checked_add(1).expect("too many FIPS guards");
            active.set(next);
        });
        Self {
            _thread: std::marker::PhantomData,
        }
    }
}

#[cfg(any(test, feature = "test-support"))]
impl Drop for FipsBackend {
    fn drop(&mut self) {
        // A guard stored in thread-local state can also be dropped during thread teardown.
        let _ = FIPS_BACKEND_GUARDS.try_with(|active| active.set(active.get().saturating_sub(1)));
    }
}

fn hard_seal_refusal(refusal: &crate::release_trust::SealRefusal) -> Option<RejectKind> {
    use crate::release_trust::SealRefusal as S;
    match refusal {
        S::DigestRevoked { .. } | S::SignerRevoked { .. } => Some(RejectKind::Revoked),
        S::RetiredRoot { .. } | S::RetiredSigner { .. } => Some(RejectKind::RetiredKey),
        S::KeysRollback { .. } => Some(RejectKind::AntiDowngrade),
        _ => None,
    }
}

enum Untrusted {
    Unsigned { reason: String },

    ThirdParty { publisher: String },
}

/// PHASE 2 - TRUST evaluation of a structurally-valid manifest + its exact library bytes against
/// the policy. Returns [`Verdict`] when the plugin may proceed (trusted, or
/// untrusted-but-explicitly-opted-in), or [`Rejected`] when it must NOT load - the DEFAULT for any
/// untrusted artifact, and ALWAYS for an anti-downgrade violation (which no opt-in can relax).
///
/// TRUST BASIS:
///   * `publisher: busbar` verifies against the EMBEDDED release key -> first-party TRUSTED with
///     zero config. Anti-downgrade is AUTOMATIC but keyed to the PLUGIN's own version line, not the
///     binary's: `version` must be at/above [`TrustPolicy::first_party_high_water`], the highest
///     version of that name this deployment has seen and loaded. An explicit rollback pin
///     ([`TrustPolicy::first_party_floors`]) replaces that floor for the pinned name.
///     [`TrustPolicy::binary_version`] is NOT a floor.
///   * A publisher in `publishers` whose signature verifies -> TRUSTED (third-party allowlisted),
///     held to the same automatic high-water floor and rollback pin as first-party.
///   * Unsigned unknown-publisher code needs `allow_untrusted`; known-invalid proof always refuses.
///   * Unknown-publisher signature text is unverified -> [`Verdict::Allowed`] only under `allow_untrusted`; else
///     [`Rejected`].
///   * On a crypto backend that admits no external plugin (`EXTERNAL_PLUGINS == false`, a FIPS
///     build), only first-party TRUSTED passes; every other outcome above that would load is
///     [`RejectKind::ExternalCrypto`] (`backend_admission`).
///
/// Anti-downgrade floors (`min_versions`, keyed by manifest `name`) are checked BEFORE any opt-in
/// relaxation and require a TRUSTED manifest at/above the floor - so a stripped-signature or
/// unknown-publisher downgrade cannot be laundered through a loose posture. The `version` field is
/// signature-covered, so it cannot be forged upward.
pub fn evaluate(
    bytes: &[u8],
    manifest: &Manifest,
    policy: &TrustPolicy,
) -> Result<Verdict, Rejected> {
    evaluate_with_evidence(bytes, manifest, policy).map(|(verdict, _)| verdict)
}

pub fn evaluate_with_evidence(
    bytes: &[u8],
    manifest: &Manifest,
    policy: &TrustPolicy,
) -> Result<(Verdict, Option<u64>), Rejected> {
    evaluate_with_verification(bytes, manifest, policy)
        .map(|(verdict, proof)| (verdict, proof.keys_version))
}

pub fn evaluate_with_verification(
    bytes: &[u8],
    manifest: &Manifest,
    policy: &TrustPolicy,
) -> Result<(Verdict, Verification), Rejected> {
    Verifier::unrestricted()
        .evaluate_with_verification(bytes, manifest, policy)
        .map_err(Rejected::from_verification)
}

/// Evaluates trust alongside authenticated release evidence and FIPS compliance classification.
pub fn evaluate_with_fips(
    bytes: &[u8],
    manifest: &Manifest,
    policy: &TrustPolicy,
    external_crypto_stamp: bool,
) -> Result<(Verdict, Verification, Option<FipsClassification>), Rejected> {
    evaluate_against_with_fips_evidence(
        &Verifier::unrestricted(),
        bytes,
        manifest,
        policy,
        RETIRED_RELEASE_KEYS,
        external_crypto_stamp,
    )
    .map_err(Rejected::from_verification)
}

#[cfg(any(test, feature = "test-support"))]
fn evaluate_against(
    bytes: &[u8],
    manifest: &Manifest,
    policy: &TrustPolicy,
    retired: &[(&str, &str)],
) -> Result<Verdict, Rejected> {
    evaluate_against_with_evidence(&Verifier::unrestricted(), bytes, manifest, policy, retired)
        .map(|(verdict, _)| verdict)
        .map_err(Rejected::from_verification)
}

pub(crate) fn evaluate_against_with_evidence(
    verifier: &Verifier<'_>,
    bytes: &[u8],
    manifest: &Manifest,
    policy: &TrustPolicy,
    retired: &[(&str, &str)],
) -> crate::verification::Result<(Verdict, Verification), Rejected> {
    evaluate_against_with_fips_evidence(verifier, bytes, manifest, policy, retired, false)
        .map(|(verdict, verification, _)| (verdict, verification))
}

pub(crate) fn evaluate_against_with_fips_evidence(
    verifier: &Verifier<'_>,
    bytes: &[u8],
    manifest: &Manifest,
    policy: &TrustPolicy,
    retired: &[(&str, &str)],
    external_crypto_stamp: bool,
) -> crate::verification::Result<(Verdict, Verification, Option<FipsClassification>), Rejected> {
    let bad_input = |why| Rejected::new(RejectKind::Tampered, why);
    let digest = verifier
        .sha256_hex(bytes)
        .map_err(|error| error.map_refused(bad_input))?;
    let mut revoked = policy.revoked.iter();
    if let Some((_, why)) = revoked.find(|(listed, _)| listed.eq_ignore_ascii_case(&digest)) {
        return Err(Rejected::new(
            RejectKind::Revoked,
            format!(
                "plugin '{}' version {} (library sha256 {digest}) is REVOKED: {why}; no trust opt-in admits it",
                manifest.name, manifest.version
            ),
        ).into());
    }
    let roots = if policy.first_party_keys.is_empty() {
        std::borrow::Cow::Owned(
            policy
                .first_party_key
                .map(FirstPartyKey::unnamed)
                .into_iter()
                .collect::<Vec<_>>(),
        )
    } else {
        std::borrow::Cow::Borrowed(policy.first_party_keys.as_slice())
    };
    let checks = crate::release_trust::Checks {
        now: match policy.release_clock {
            Some(now) => now,
            None if policy.release_enforce_expiry
                && manifest.publisher == FIRST_PARTY_PUBLISHER =>
            {
                crate::release_trust::try_now().map_err(|e| {
                    Rejected::new(RejectKind::VerificationUnavailable, e.to_string())
                })?
            }
            None => 0,
        },
        keys_floor: policy.release_keys_floor,
        enforce_expiry: policy.release_enforce_expiry,
    };
    // Integrity is independent of provenance, including unknown-publisher opt-ins.
    if digest != manifest.sha256.to_ascii_lowercase() {
        return Err(Rejected::new(
            RejectKind::Tampered,
            "library hash does not match the manifest".into(),
        )
        .into());
    }
    let parsed_seal = if let Some(seal) = crate::release_trust::wire::read_seal(&manifest.signature)
    {
        let malformed = |why| {
            Rejected::new(
                RejectKind::Tampered,
                format!("release seal refused (release-seal-malformed): {why}"),
            )
        };
        let (keys, targets) = seal.map_err(malformed)?;
        let keys = verifier
            .read_keys(&keys)
            .map_err(|error| error.map_refused(malformed))?;
        let targets = crate::release_trust::wire::read_targets(&targets).map_err(malformed)?;
        Some((keys, targets))
    } else {
        None
    };
    let mut verification = Verification::default();
    let mut attest = None;
    let trusted_or_untrusted: Result<bool, Untrusted> = if manifest.publisher
        == FIRST_PARTY_PUBLISHER
    {
        if manifest.mldsa65_signature.is_some() {
            return Err(Rejected::new(
                RejectKind::Tampered,
                "first-party manifests must not carry mldsa65_signature; ML-DSA-65 co-signatures belong inside the release seal".into(),
            )
            .into());
        }
        if let Some((_, key, why)) = retired_signer(verifier, manifest, retired)
            .map_err(|error| error.map_refused(bad_input))?
        {
            return Err(Rejected::new(
                RejectKind::RetiredKey,
                format!("retired Busbar key {key}: {why}"),
            )
            .into());
        }
        let verify = |checks| {
            let (keys, targets) = parsed_seal.as_ref().ok_or_else(|| FirstPartyUnverified::Malformed(
                "Busbar artifacts require a release seal; embedded roots sign keys documents, not artifacts".into(),
            ))?;
            verify_bound_release(
                verifier,
                manifest,
                &digest,
                &roots,
                checks,
                crate::release_trust::ReleaseDocuments::Parsed(keys, targets),
                crate::release_trust::PLUGIN_TARGET,
            )
        };
        let expired_seal = parsed_seal.as_ref().is_some_and(|(keys, targets)| {
            keys.doc.expires <= checks.now || targets.doc.expires <= checks.now
        });
        // Expiry cannot hide an authenticated revocation or rollback refusal.
        if checks.enforce_expiry && expired_seal {
            let installed = crate::release_trust::Checks {
                enforce_expiry: false,
                ..checks
            };
            let refusal = match verify(installed) {
                Err(VerificationError::Unavailable(error)) => {
                    return Err(VerificationError::Unavailable(error))
                }
                Err(VerificationError::Refused(error)) => Some(error),
                Ok(_) => None,
            };
            if let Some(FirstPartyUnverified::Release {
                refusal,
                trusted_keys,
            }) = refusal
            {
                if let Some(kind) = hard_seal_refusal(&refusal) {
                    return Err(Rejected {
                        trusted_keys,
                        ..Rejected::new(
                            kind,
                            format!(
                                "Busbar release proof refused ({}): {refusal}",
                                refusal.code()
                            ),
                        )
                    }
                    .into());
                }
            }
        }
        match verify(checks) {
            Ok((root, verified)) => {
                attest = verified.attest;
                verification = Verification {
                    root: Some(
                        verifier
                            .key_id(&root.key)
                            .map_err(|error| error.map_refused(bad_input))?,
                    ),
                    signers: verified.signers,
                    keys_version: Some(verified.keys_version),
                };
                Ok(true)
            }
            Err(VerificationError::Unavailable(error)) => {
                return Err(VerificationError::Unavailable(error))
            }
            Err(VerificationError::Refused(unverified)) => {
                let kind = match &unverified {
                    FirstPartyUnverified::Release { refusal, .. } => {
                        hard_seal_refusal(refusal).unwrap_or(RejectKind::Tampered)
                    }
                    _ => RejectKind::Tampered,
                };
                return Err(Rejected {
                    trusted_keys: unverified.trusted_keys().to_vec(),
                    ..Rejected::new(kind, format!("Busbar release proof refused: {unverified}; allow_untrusted never admits invalid proof from a known publisher"))
                }.into());
            }
        }
    } else if let Some(publisher) = policy.publishers.get(&manifest.publisher) {
        if !publisher.plugins.contains(&manifest.name) {
            return Err(Rejected::new(
                RejectKind::PublisherScope,
                format!(
                    "publisher '{}' is not authorized for plugin '{}'",
                    manifest.publisher, manifest.name
                ),
            )
            .into());
        }
        let mut verified = None;
        if let Ok(signature) = publisher_signature(manifest) {
            let canonical = canonical_manifest_bytes(manifest);
            for key in &publisher.keys {
                if verifier
                    .verify(&ReleaseKey::Ed25519(key.key), &canonical, &signature)
                    .map_err(VerificationError::Unavailable)?
                {
                    verified = Some(key);
                    break;
                }
            }
        }
        match verified {
            Some(key) if key.revoked || ReleaseKey::Ed25519(key.key).retired_reason().is_some() => {
                return Err(Rejected::new(RejectKind::Revoked, format!("publisher '{}' signed with a revoked key", manifest.publisher)).into());
            }
            Some(key) => {
                verification.signers.push(verifier.key_id(&ReleaseKey::Ed25519(key.key)).map_err(|error| error.map_refused(bad_input))?);
                if !publisher.mldsa65_keys.is_empty() {
                    let mut verified_pq = None;
                    if let Ok(pq_sig) = publisher_mldsa65_signature(manifest) {
                        let preimage = mldsa65_manifest_preimage(manifest);
                        for pq_key in &publisher.mldsa65_keys {
                            if verifier
                                .verify_mldsa65(&pq_key.key, &preimage, &pq_sig)
                                .map_err(VerificationError::Unavailable)?
                            {
                                verified_pq = Some(pq_key);
                                break;
                            }
                        }
                    }
                    match verified_pq {
                        Some(pq_key) if pq_key.revoked => {
                            return Err(Rejected::new(
                                RejectKind::Revoked,
                                format!(
                                    "publisher '{}' co-signed with a revoked ML-DSA-65 key",
                                    manifest.publisher
                                ),
                            )
                            .into());
                        }
                        Some(pq_key) => {
                            let release_key = ReleaseKey::MlDsa65(pq_key.key.clone());
                            verification.signers.push(
                                verifier
                                    .key_id(&release_key)
                                    .map_err(|error| error.map_refused(bad_input))?,
                            );
                        }
                        None if publisher.mldsa65_keys.iter().all(|k| k.revoked) => {
                            return Err(Rejected::new(
                                RejectKind::Revoked,
                                format!(
                                    "all configured ML-DSA-65 keys for publisher '{}' are revoked; refusing classical-only fallback",
                                    manifest.publisher
                                ),
                            )
                            .into());
                        }
                        None => {
                            return Err(Rejected::new(
                                RejectKind::Tampered,
                                format!(
                                    "ML-DSA-65 co-signature from configured publisher '{}' is absent or invalid; allow_untrusted never admits it",
                                    manifest.publisher
                                ),
                            )
                            .into());
                        }
                    }
                }
                Ok(false)
            }
            None => return Err(Rejected::new(RejectKind::Tampered, format!("signature from configured publisher '{}' is absent or invalid; allow_untrusted never admits it", manifest.publisher)).into()),
        }
    } else if manifest.signature.trim().is_empty() {
        Err(Untrusted::Unsigned {
            reason: "manifest carries no signature".into(),
        })
    } else {
        Err(Untrusted::ThirdParty {
            publisher: crate::refusal::diagnostic_label(&manifest.publisher),
        })
    };

    // Every TRUSTED publisher, Busbar and operator-configured alike, is held to its automatic
    // high-water mark: an old validly signed release is a replay whoever signed it. An
    // `allow_untrusted` admission proves no version, so it carries no automatic floor.
    if let Ok(first_party) = trusted_or_untrusted {
        let who = if first_party {
            "first-party"
        } else {
            "trusted-publisher"
        };
        let pinned = policy.first_party_floors.get(&manifest.name);
        let floor = pinned
            .or_else(|| policy.first_party_high_water.get(&manifest.name))
            .map(String::as_str)
            .unwrap_or("");
        // An authored pin must also be a well-formed authored version (DES-359 r3 L11); a stored
        // high-water mark is read as it was written.
        let unreadable_pin = pinned.is_some() && !crate::metadata::semver::valid_authored(floor);
        if !floor.is_empty() && (unreadable_pin || !version_at_least(&manifest.version, floor)) {
            let why = if pinned.is_some() {
                "the PINNED rollback floor"
            } else {
                "the highest version of this plugin this deployment has seen and loaded"
            };
            return Err(Rejected::new(
                RejectKind::AntiDowngrade,
                format!(
                    "{who} plugin '{}' version {} is below the required {who} floor {} \
                     ({why}) ({who} anti-downgrade). A validly-signed but OLD release is \
                     still a signed artifact an attacker can replay, so this is a hard reject no \
                     trust opt-in can relax. To install this version DELIBERATELY, roll the plugin \
                     back explicitly (the audited plugins.rollback admin action), which replaces \
                     the floor for this plugin name only.{}",
                    manifest.name,
                    manifest.version,
                    floor,
                    floor_note(floor, pinned.is_some())
                ),
            )
            .into());
        }
    }

    if let Some(floor) = policy.min_versions.get(&manifest.name) {
        match &trusted_or_untrusted {
            Ok(_)
                if version_at_least(&manifest.version, floor)
                    && (floor.is_empty() || crate::metadata::semver::valid_authored(floor)) => {}
            Ok(_) => {
                return Err(Rejected::new(
                    RejectKind::AntiDowngrade,
                    format!(
                        "plugin '{}' version {} is below the pinned minimum {floor} \
                         (anti-downgrade){}",
                        manifest.name,
                        manifest.version,
                        floor_note(floor, true)
                    ),
                )
                .into());
            }
            Err(_) => {
                return Err(Rejected::new(
                    RejectKind::UntrustedFloored,
                    format!(
                        "plugin '{}' has a pinned minimum version {floor} but the load could not \
                         prove it meets the floor (not signed by a trusted key); a trusted manifest \
                         at or above the floor is required (anti-downgrade){}",
                        manifest.name,
                        floor_note(floor, true)
                    ),
                ).into());
            }
        }
    }

    let verdict = match trusted_or_untrusted {
        Ok(first_party) => Ok(Verdict::Trusted {
            publisher: manifest.publisher.clone(),
            first_party,
        }),
        Err(untrusted) => {
            let (kind, reason) = match untrusted {
                Untrusted::Unsigned { reason } => (RejectKind::Unsigned, reason),
                Untrusted::ThirdParty { publisher } => (RejectKind::UnknownPublisher, format!("publisher '{publisher}' has no configured verification authority; signature presence does not establish provenance")),
            };
            if policy.allow_untrusted {
                Ok(Verdict::Allowed {
                    reason,
                    allow: AllowReason::Untrusted,
                })
            } else {
                Err(Rejected::new(kind, format!("{reason}; set plugins.trust.allow_untrusted=true only to permit unverified code")))
            }
        }
    };
    backend_admission(
        manifest,
        verdict,
        attest.as_ref(),
        policy.fips_strict,
        &policy.known_non_fips,
        external_crypto_stamp,
    )
    .map(|verdict| {
        let fips = classify_fips(
            manifest,
            &verdict,
            attest.as_ref(),
            &policy.known_non_fips,
            external_crypto_stamp,
        );
        (verdict, verification, fips)
    })
    .map_err(VerificationError::Refused)
}

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub mod test_support {
    use super::*;
    pub fn signature_ok_guarded(
        verifier: &Verifier<'_>,
        manifest: &Manifest,
        bytes: &[u8],
        key: &VerifyingKey,
    ) -> crate::verification::Result<()> {
        super::signature_ok_guarded(verifier, manifest, bytes, key)
    }
    pub fn release_key_parse_error(spec: Option<&str>) -> Option<String> {
        super::release_key_parse_error(spec)
    }
    pub fn hard_seal_refusal(refusal: &crate::release_trust::SealRefusal) -> Option<RejectKind> {
        super::hard_seal_refusal(refusal)
    }
    pub fn floor_note(floor: &str) -> &'static str {
        super::floor_note(floor, true)
    }
    pub fn evaluate_against(
        bytes: &[u8],
        manifest: &Manifest,
        policy: &TrustPolicy,
        retired: &[(&str, &str)],
    ) -> Result<Verdict, Rejected> {
        super::evaluate_against(bytes, manifest, policy, retired)
    }
}

#[cfg(test)]
#[path = "tests/sign_tests.rs"]
mod tests;
