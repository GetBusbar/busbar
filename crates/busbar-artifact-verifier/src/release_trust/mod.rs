// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

pub mod wire;
use crate::verification::{VerificationError, Verifier};

use std::collections::{BTreeMap, BTreeSet};

const ROOT_THRESHOLD: usize = 1;

pub const PLUGINS_ROLE: &str = "busbar-plugins";

pub const PLUGIN_TARGET: &str = env!("BUSBAR_PLUGIN_TARGET");

#[must_use]
pub fn now() -> u64 {
    try_now().unwrap_or(u64::MAX)
}

/// Read the wall clock for freshness checks.
pub fn try_now() -> Result<u64, &'static str> {
    clock_secs(std::time::SystemTime::now())
}

fn clock_secs(at: std::time::SystemTime) -> Result<u64, &'static str> {
    at.duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| "the system clock is before the Unix epoch; correct the clock to check release freshness")
}

/// Public key held by a release root or delegated signer.
#[derive(Clone, PartialEq, Eq)]
pub enum ReleaseKey {
    Ed25519(crate::sign::VerifyingKey),
    /// 65-byte uncompressed SEC1 P-256 point (`04 || x || y`).
    P256([u8; 65]),
    /// 1952-byte FIPS 204 ML-DSA-65 public key (boxed to avoid large stack arrays).
    MlDsa65(Box<[u8; busbar_crypto::mldsa65::PUBLIC_KEY_LEN]>),
}

impl ReleaseKey {
    #[must_use]
    pub fn algorithm(&self) -> &'static str {
        match self {
            ReleaseKey::Ed25519(_) => "ed25519",
            ReleaseKey::P256(_) => "p256",
            ReleaseKey::MlDsa65(_) => "mldsa65",
        }
    }

    #[must_use]
    pub fn is_post_quantum(&self) -> bool {
        matches!(self, ReleaseKey::MlDsa65(_))
    }

    #[must_use]
    pub fn public_hex(&self) -> String {
        match self {
            ReleaseKey::Ed25519(k) => hex::encode(k.as_bytes()),
            ReleaseKey::P256(p) => hex::encode(p),
            ReleaseKey::MlDsa65(pk) => hex::encode(pk.as_slice()),
        }
    }

    #[must_use]
    pub fn retired_reason(&self) -> Option<&'static str> {
        let ReleaseKey::Ed25519(key) = self else {
            return None;
        };
        crate::sign::RETIRED_RELEASE_KEYS
            .iter()
            .find_map(|(encoded, why)| {
                hex::decode(encoded)
                    .ok()
                    .filter(|bytes| bytes.as_slice() == key.as_bytes())
                    .map(|_| *why)
            })
    }
}

impl std::fmt::Debug for ReleaseKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.algorithm(), self.public_hex())
    }
}

impl PartialEq<crate::sign::VerifyingKey> for ReleaseKey {
    fn eq(&self, other: &crate::sign::VerifyingKey) -> bool {
        matches!(self, ReleaseKey::Ed25519(k) if k == other)
    }
}

/// Signer key ids and threshold for a release role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub keyids: Vec<String>,
    pub threshold: u64,
}

/// Decoded release keys document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KeysDoc {
    pub version: u64,
    pub expires: u64,
    pub keys: BTreeMap<String, ReleaseKey>,
    pub roles: BTreeMap<String, Role>,
    pub revoked_keyids: BTreeSet<String>,
    pub revoked_digests: BTreeMap<String, String>,
}

/// Single release manifest target entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    pub name: String,
    pub version: String,
    pub target: String,
    pub sha256: String,
    pub length: u64,
    pub attest: Option<Attest>,
}

/// Threshold-signed release attestation naming the crypto backend and verified CI gates.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Attest {
    pub backend: String,
    pub gates: BTreeMap<String, String>,
}

/// Required attested gates for loading a first-party plugin under a FIPS backend.
pub const FIPS_GATES: [&str; 2] = ["crypto-graph", "fips-verify"];

/// Verifies `attest` matches `backend` and includes all [`FIPS_GATES`].
pub fn fips_attested(attest: Option<&Attest>, backend: &str) -> Result<(), String> {
    let Some(attest) = attest else {
        return Err("its release manifest attests no gates for it".to_string());
    };
    if attest.backend != backend {
        return Err(format!(
            "its release attests the gates for the '{}' crypto backend, not this binary's '{backend}'",
            attest.backend
        ));
    }
    let missing: Vec<&str> = FIPS_GATES
        .into_iter()
        .filter(|gate| !attest.gates.contains_key(*gate))
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "its release does not attest the {} gate(s)",
            missing.join(" and ")
        ))
    }
}

/// A release manifest, decoded.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TargetsDoc {
    /// The keys-document role whose signers sign it.
    pub role: String,
    pub version: u64,
    /// Unix seconds; refused at or after.
    pub expires: u64,
    pub targets: Vec<Target>,
}

/// A decoded document with the exact bytes its signatures cover and its `(keyid, signature)`s.
#[derive(Debug, Clone)]
pub struct Signed<T> {
    pub doc: T,
    pub signed_bytes: Vec<u8>,
    pub signatures: Vec<(String, Vec<u8>)>,
}

/// The two documents a sealed plugin carries, as their encoded bytes.
#[derive(Debug, Clone, Copy)]
pub struct Seal<'a> {
    pub keys: &'a [u8],
    pub targets: &'a [u8],
}

/// The artefact being judged.
#[derive(Debug, Clone, Copy)]
pub struct Subject<'a> {
    pub name: &'a str,
    pub version: &'a str,
    /// The target the release must list it for ([`PLUGIN_TARGET`] in the loader).
    pub target: &'a str,
    /// sha256 of its canonical manifest bytes.
    pub sha256: &'a str,
    /// sha256 of its library bytes (a revocation may name either).
    pub lib_sha256: &'a str,
}

/// The facts a verification is judged against.
#[derive(Debug, Clone, Copy)]
pub struct Checks {
    /// Unix seconds now.
    pub now: u64,
    /// The highest keys-document version this deployment has accepted (0: none).
    pub keys_floor: u64,
    /// Whether the documents' `expires` is judged (TUF's semantics): at INSTALL, FETCH and UPDATE
    /// time, yes; at BOOT, for a plugin already installed, no, so an installed plugin never stops
    /// loading because time passed. Signatures, revocations and rollback are judged either way.
    pub enforce_expiry: bool,
}

/// A verified chain: which root vouched for the keys document, which signers signed the release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified {
    /// The id of the root key (from the compiled-in list) that signed the keys document.
    pub root: String,
    /// The key ids whose signatures met the role's threshold; signatures past it are not checked.
    pub signers: Vec<String>,
    pub keys_version: u64,
    pub targets_version: u64,
    /// The attestation of the target entry this artefact matched.
    pub attest: Option<Attest>,
}

/// Why a sealed plugin was refused. [`SealRefusal::code`] is the audit record's stable token;
/// [`Display`](std::fmt::Display) says what failed and what to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SealRefusal {
    /// Verification authority or the selected provider became unavailable.
    Unavailable(busbar_crypto::verification::Failure),
    /// A document is not one well-formed document of its kind.
    Malformed { doc: &'static str, why: String },
    /// No compiled-in root key's signature on the keys document verifies.
    KeysSignature { roots: Vec<String> },
    /// A retired root signed the keys document, and current roots did not meet the threshold.
    RetiredRoot { id: String, why: String },
    /// A permanently retired delegated signer signed, and current signers missed the threshold.
    RetiredSigner { id: String, why: String },
    /// The keys document has expired.
    KeysExpired {
        version: u64,
        expires: u64,
        now: u64,
    },
    /// The keys document is older than one this deployment has accepted.
    KeysRollback { version: u64, floor: u64 },
    /// The keys document names no signers for the role, or a zero threshold.
    NoRole { role: String },
    /// Fewer than the role's threshold of its signers signed the release manifest.
    TargetsSignature {
        role: String,
        threshold: u64,
        valid: u64,
    },
    /// A revoked signer provided a valid signature, and current signers missed the threshold.
    SignerRevoked { keyids: Vec<String> },
    /// The release manifest has expired.
    TargetsExpired {
        version: u64,
        expires: u64,
        now: u64,
    },
    /// The keys document revokes this artefact's digest.
    DigestRevoked { digest: String, why: String },
    /// The release manifest does not list this name and version at all.
    Unlisted { name: String, version: String },
    /// It lists this name and version, but not for this binary's target.
    WrongTarget {
        name: String,
        version: String,
        target: String,
        listed: Vec<String>,
    },
    /// It lists this name, version and target with another digest.
    HashMismatch {
        name: String,
        version: String,
        target: String,
        listed: String,
        actual: String,
    },
}

impl SealRefusal {
    #[must_use]
    pub fn code(&self) -> &'static str {
        match self {
            SealRefusal::Unavailable(_) => "verification-unavailable",
            SealRefusal::Malformed { .. } => "release-seal-malformed",
            SealRefusal::KeysSignature { .. } => "keys-signature",
            SealRefusal::RetiredRoot { .. } => "retired-root",
            SealRefusal::RetiredSigner { .. } => "retired-signer",
            SealRefusal::KeysExpired { .. } => "keys-expired",
            SealRefusal::KeysRollback { .. } => "keys-rollback",
            SealRefusal::NoRole { .. } => "keys-no-role",
            SealRefusal::TargetsSignature { .. } => "release-signature",
            SealRefusal::SignerRevoked { .. } => "signer-revoked",
            SealRefusal::TargetsExpired { .. } => "release-expired",
            SealRefusal::DigestRevoked { .. } => "digest-revoked",
            SealRefusal::Unlisted { .. } => "not-in-release",
            SealRefusal::WrongTarget { .. } => "wrong-target",
            SealRefusal::HashMismatch { .. } => "hash-mismatch",
        }
    }
}

impl std::fmt::Display for SealRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let t = wire::format_time;
        match self {
            SealRefusal::Unavailable(error) => error.fmt(f),
            SealRefusal::Malformed { doc, why } => write!(
                f,
                "the {doc} this plugin carries cannot be read ({why}); reinstall the plugin from \
                 its published release"
            ),
            SealRefusal::KeysSignature { roots } => write!(
                f,
                "the keys document is not signed by any root key this build trusts [{}]; the \
                 plugin was not released by busbar, or this binary predates its root",
                roots.join(", ")
            ),
            SealRefusal::RetiredRoot { id, why } => write!(
                f,
                "the keys document is signed by retired root '{id}': {why}; install a release \
                 sealed under a current busbar root"
            ),
            SealRefusal::RetiredSigner { id, why } => write!(
                f,
                "the release manifest is signed by permanently retired signer '{id}': {why}; \
                 install a release sealed by a current release signer"
            ),
            SealRefusal::KeysExpired {
                version,
                expires,
                now,
            } => write!(
                f,
                "the keys document (version {version}) expired at {} (now {}); install a release \
                 of the plugin sealed under a current keys document",
                t(*expires),
                t(*now)
            ),
            SealRefusal::KeysRollback { version, floor } => write!(
                f,
                "the keys document is version {version}, older than version {floor} this \
                 deployment has already accepted (rollback); install a release sealed under \
                 version {floor} or later"
            ),
            SealRefusal::NoRole { role } => write!(
                f,
                "the keys document names no signers (or a zero threshold) for the '{role}' role, \
                 so nothing it signs can be trusted"
            ),
            SealRefusal::TargetsSignature {
                role,
                threshold,
                valid,
            } => write!(
                f,
                "the release manifest carries {valid} valid signature(s) from the '{role}' \
                 signers, below the threshold of {threshold}; install a published release with \
                 enough signatures from current signers to meet the threshold"
            ),
            SealRefusal::SignerRevoked { keyids } => write!(
                f,
                "the release manifest has signatures from revoked keys [{}] and too few valid \
                 signatures from current signers to meet the required threshold. Install a \
                 published release with a seal that meets the threshold",
                keyids.join(", ")
            ),
            SealRefusal::TargetsExpired {
                version,
                expires,
                now,
            } => write!(
                f,
                "the release manifest (version {version}) expired at {} (now {}); install a \
                 current release of the plugin",
                t(*expires),
                t(*now)
            ),
            SealRefusal::DigestRevoked { digest, why } => write!(
                f,
                "this artefact (sha256 {digest}) is REVOKED by the keys document: {why}; it never \
                 loads, install a release that is not revoked"
            ),
            SealRefusal::Unlisted { name, version } => write!(
                f,
                "the release manifest does not list '{name}' version {version}; the plugin was \
                 not part of the release its seal names"
            ),
            SealRefusal::WrongTarget {
                name,
                version,
                target,
                listed,
            } => write!(
                f,
                "the release manifest lists '{name}' version {version} for [{}], not for this \
                 binary's target {target}; install the {target} build of the plugin",
                listed.join(", ")
            ),
            SealRefusal::HashMismatch {
                name,
                version,
                target,
                listed,
                actual,
            } => write!(
                f,
                "the release manifest lists '{name}' version {version} for {target} as sha256 \
                 {listed}, but this plugin's canonical manifest is sha256 {actual}: it is not \
                 the released artefact (altered after release)"
            ),
        }
    }
}

pub fn check_fresh(seal: Seal<'_>, now: u64) -> Result<(), SealRefusal> {
    let malformed = |doc: &'static str| move |why: String| SealRefusal::Malformed { doc, why };
    let keys = Verifier::unrestricted()
        .read_keys(seal.keys)
        .map_err(|error| match error {
            VerificationError::Refused(why) => malformed("keys document")(why),
            VerificationError::Unavailable(error) => SealRefusal::Unavailable(error),
        })?
        .doc;
    if keys.expires <= now {
        return Err(SealRefusal::KeysExpired {
            version: keys.version,
            expires: keys.expires,
            now,
        });
    }
    let targets = wire::read_targets(seal.targets)
        .map_err(malformed("release manifest"))?
        .doc;
    if targets.expires <= now {
        return Err(SealRefusal::TargetsExpired {
            version: targets.version,
            expires: targets.expires,
            now,
        });
    }
    Ok(())
}

pub fn verify_release(
    roots: &[crate::sign::FirstPartyKey],
    seal: Seal<'_>,
    subject: Subject<'_>,
    checks: Checks,
) -> Result<Verified, SealRefusal> {
    Verifier::unrestricted()
        .verify_release(roots, seal, subject, checks)
        .map_err(|error| match error {
            VerificationError::Refused(refusal) => refusal,
            VerificationError::Unavailable(error) => SealRefusal::Unavailable(error),
        })
}

#[derive(Clone, Copy)]
pub(crate) enum ReleaseDocuments<'a> {
    Encoded(Seal<'a>),
    Parsed(&'a Signed<KeysDoc>, &'a Signed<TargetsDoc>),
}

pub(crate) fn verify_release_guarded(
    verifier: &Verifier<'_>,
    roots: &[crate::sign::FirstPartyKey],
    seal: ReleaseDocuments<'_>,
    subject: Subject<'_>,
    checks: Checks,
) -> crate::verification::Result<Verified, SealRefusal> {
    let malformed = |doc: &'static str| move |why: String| SealRefusal::Malformed { doc, why };

    let keys = match seal {
        ReleaseDocuments::Encoded(raw) => std::borrow::Cow::Owned(
            verifier
                .read_keys(raw.keys)
                .map_err(|error| error.map_refused(malformed("keys document")))?,
        ),
        ReleaseDocuments::Parsed(keys, _) => std::borrow::Cow::Borrowed(keys),
    };
    // A signature list is not itself signed, so its length is the sender's choice: each key id gets
    // one verification, its first signature's, and none runs once its algorithm class meets its
    // threshold. When any ML-DSA-65 root is embedded alongside classical roots, BOTH a classical
    // root and an ML-DSA-65 root MUST vouch for the keys document (fail-closed hybrid verification).
    let has_classical_roots = roots.iter().any(|r| !r.key.is_post_quantum());
    let has_pq_roots = roots.iter().any(|r| r.key.is_post_quantum());
    let required_classical_roots = if has_classical_roots {
        ROOT_THRESHOLD
    } else {
        0
    };
    let required_pq_roots = if has_pq_roots { ROOT_THRESHOLD } else { 0 };
    let keys_pq_msg = has_pq_roots.then(|| wire::mldsa65_keys_preimage(&keys.signed_bytes));
    let mut untried = BTreeMap::new();
    for root in roots {
        let id = verifier
            .key_id(&root.key)
            .map_err(|error| error.map_refused(malformed("root key")))?;
        untried.entry(id).or_insert(root);
    }
    let mut classical_vouching: Vec<&str> = Vec::new();
    let mut pq_vouching: Vec<&str> = Vec::new();
    let mut retired = None;
    for (keyid, sig) in &keys.signatures {
        if (has_classical_roots || has_pq_roots)
            && classical_vouching.len() >= required_classical_roots
            && pq_vouching.len() >= required_pq_roots
        {
            break;
        }
        let Some(root) = untried.remove(keyid) else {
            continue;
        };
        let is_pq = root.key.is_post_quantum();
        if (is_pq && pq_vouching.len() >= required_pq_roots)
            || (!is_pq && classical_vouching.len() >= required_classical_roots)
        {
            continue;
        }
        let msg: &[u8] = if is_pq {
            keys_pq_msg
                .as_deref()
                .unwrap_or(keys.signed_bytes.as_slice())
        } else {
            keys.signed_bytes.as_slice()
        };
        if verifier
            .verify(&root.key, msg, sig)
            .map_err(VerificationError::Unavailable)?
        {
            if let Some(why) = root.retired_reason() {
                retired.get_or_insert_with(|| SealRefusal::RetiredRoot {
                    id: root.id.clone(),
                    why: why.to_string(),
                });
            } else if is_pq {
                if !pq_vouching.contains(&root.id.as_str()) {
                    pq_vouching.push(&root.id);
                }
            } else if !classical_vouching.contains(&root.id.as_str()) {
                classical_vouching.push(&root.id);
            }
        }
    }
    let root_ok = (has_classical_roots || has_pq_roots)
        && classical_vouching.len() >= required_classical_roots
        && pq_vouching.len() >= required_pq_roots;
    if !root_ok {
        return Err(retired
            .unwrap_or_else(|| SealRefusal::KeysSignature {
                roots: roots.iter().map(|r| r.id.clone()).collect(),
            })
            .into());
    }
    let primary_root = classical_vouching
        .first()
        .or_else(|| pq_vouching.first())
        .copied()
        .expect("validated root chain has at least one vouching root");
    let kd = &keys.doc;
    if checks.enforce_expiry && kd.expires <= checks.now {
        return Err(SealRefusal::KeysExpired {
            version: kd.version,
            expires: kd.expires,
            now: checks.now,
        }
        .into());
    }
    if kd.version < checks.keys_floor {
        return Err(SealRefusal::KeysRollback {
            version: kd.version,
            floor: checks.keys_floor,
        }
        .into());
    }
    let role = match kd.roles.get(PLUGINS_ROLE) {
        Some(r) if r.threshold > 0 && !r.keyids.is_empty() => r,
        _ => {
            return Err(SealRefusal::NoRole {
                role: PLUGINS_ROLE.to_string(),
            }
            .into());
        }
    };

    let targets = match seal {
        ReleaseDocuments::Encoded(raw) => std::borrow::Cow::Owned(
            wire::read_targets(raw.targets).map_err(malformed("release manifest"))?,
        ),
        ReleaseDocuments::Parsed(_, targets) => std::borrow::Cow::Borrowed(targets),
    };
    if targets.doc.role != PLUGINS_ROLE {
        return Err(SealRefusal::Malformed {
            doc: "release manifest",
            why: format!("it names role '{}', not '{PLUGINS_ROLE}'", targets.doc.role),
        }
        .into());
    }
    // Whenever any ML-DSA-65 root is embedded, the delegated role must verify BOTH distinct
    // non-revoked classical signers >= role.threshold AND at least one distinct non-revoked
    // ML-DSA-65 signer. The loop never short-circuits after satisfying only the classical count.
    let require_pq_role = has_pq_roots;
    let targets_pq_msg =
        require_pq_role.then(|| wire::mldsa65_targets_preimage(&targets.signed_bytes));
    let (mut classical_signers, mut pq_signers, mut revoked): (
        Vec<String>,
        Vec<String>,
        Vec<String>,
    ) = (Vec::new(), Vec::new(), Vec::new());
    let mut retired_signer = None;
    let mut untried: BTreeSet<&String> = role.keyids.iter().collect();
    for (keyid, sig) in &targets.signatures {
        let classical_done = (classical_signers.len() as u64) >= role.threshold;
        let pq_done = !require_pq_role || !pq_signers.is_empty();
        if classical_done && pq_done {
            break;
        }
        if !untried.remove(keyid) {
            continue;
        }
        let Some(key) = kd.keys.get(keyid) else {
            continue;
        };
        let is_pq = key.is_post_quantum();
        if (is_pq && pq_done) || (!is_pq && classical_done) {
            continue;
        }
        let msg: &[u8] = if is_pq {
            targets_pq_msg
                .as_deref()
                .unwrap_or(targets.signed_bytes.as_slice())
        } else {
            targets.signed_bytes.as_slice()
        };
        if verifier
            .verify(key, msg, sig)
            .map_err(VerificationError::Unavailable)?
        {
            if let Some(why) = key.retired_reason() {
                retired_signer.get_or_insert_with(|| SealRefusal::RetiredSigner {
                    id: keyid.clone(),
                    why: why.to_string(),
                });
            } else if kd.revoked_keyids.contains(keyid) {
                revoked.push(keyid.clone());
            } else if is_pq {
                pq_signers.push(keyid.clone());
            } else {
                classical_signers.push(keyid.clone());
            }
        }
    }
    let classical_ok = (classical_signers.len() as u64) >= role.threshold;
    let pq_ok = !require_pq_role || !pq_signers.is_empty();
    if !classical_ok || !pq_ok {
        if let Some(retired) = retired_signer {
            return Err(retired.into());
        }
        return Err(if !revoked.is_empty() {
            SealRefusal::SignerRevoked { keyids: revoked }
        } else if !classical_ok {
            SealRefusal::TargetsSignature {
                role: PLUGINS_ROLE.to_string(),
                threshold: role.threshold,
                valid: classical_signers.len() as u64,
            }
        } else {
            SealRefusal::TargetsSignature {
                role: format!("{PLUGINS_ROLE} (mldsa65)"),
                threshold: 1,
                valid: 0,
            }
        }
        .into());
    }
    let mut signers = classical_signers;
    signers.extend(pq_signers);
    let td = &targets.doc;
    if checks.enforce_expiry && td.expires <= checks.now {
        return Err(SealRefusal::TargetsExpired {
            version: td.version,
            expires: td.expires,
            now: checks.now,
        }
        .into());
    }

    for digest in [subject.sha256, subject.lib_sha256] {
        if let Some(why) = kd.revoked_digests.get(&digest.to_ascii_lowercase()) {
            return Err(SealRefusal::DigestRevoked {
                digest: digest.to_ascii_lowercase(),
                why: why.clone(),
            }
            .into());
        }
    }
    let same_release: Vec<&Target> = td
        .targets
        .iter()
        .filter(|t| t.name == subject.name && t.version == subject.version)
        .collect();
    if same_release.is_empty() {
        return Err(SealRefusal::Unlisted {
            name: subject.name.to_string(),
            version: subject.version.to_string(),
        }
        .into());
    }
    let Some(entry) = same_release.iter().find(|t| t.target == subject.target) else {
        return Err(SealRefusal::WrongTarget {
            name: subject.name.to_string(),
            version: subject.version.to_string(),
            target: subject.target.to_string(),
            listed: same_release.iter().map(|t| t.target.clone()).collect(),
        }
        .into());
    };
    if entry.sha256 != subject.sha256.to_ascii_lowercase() {
        return Err(SealRefusal::HashMismatch {
            name: subject.name.to_string(),
            version: subject.version.to_string(),
            target: subject.target.to_string(),
            listed: entry.sha256.clone(),
            actual: subject.sha256.to_ascii_lowercase(),
        }
        .into());
    }
    Ok(Verified {
        root: primary_root.to_string(),
        signers,
        keys_version: kd.version,
        targets_version: td.version,
        attest: entry.attest.clone(),
    })
}

#[cfg(feature = "test-support")]
#[doc(hidden)]
pub fn test_clock_secs(at: std::time::SystemTime) -> u64 {
    clock_secs(at).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod refusal_display_tests {
    use super::SealRefusal;

    #[test]
    fn below_threshold_diagnosis_preserves_nonzero_current_signer_count() {
        let refusal = SealRefusal::TargetsSignature {
            role: "release".into(),
            threshold: 2,
            valid: 1,
        };
        let text = refusal.to_string();
        assert!(text.contains("1 valid signature(s)"));
        assert!(text.contains("threshold of 2"));
        assert!(!text.contains("not signed by a current"));
    }
}

#[cfg(test)]
mod clock_tests {
    use super::*;
    #[test]
    fn pre_epoch_freshness_check_reports_the_clock() {
        let epoch = std::time::UNIX_EPOCH;
        assert_eq!(clock_secs(epoch), Ok(0));
        assert_eq!(
            clock_secs(epoch - std::time::Duration::from_secs(1)),
            Err("the system clock is before the Unix epoch; correct the clock to check release freshness")
        );
    }
}

#[cfg(test)]
#[path = "../tests/release_trust_tests.rs"]
mod tests;
