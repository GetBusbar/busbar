// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// One axis of a hook manifest's declared intent — the SAME `no ⊂ ro ⊂ rw` ladder the operator
/// grant uses, so the core can compare "declared" against "granted" directly. `rw` is meaningful
/// only on the `prompt` axis (identity is never rewritten); on `user` it reads as "at least ro".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NeedLevel {
    /// Declares no need for this content (the default).
    #[default]
    No,
    /// Asks to READ this content.
    Ro,
    /// Asks to read AND rewrite (prompt axis only).
    Rw,
}

impl NeedLevel {
    /// Whether the plugin declared it needs to READ this axis (`ro` or `rw`).
    #[must_use]
    pub fn wants_read(self) -> bool {
        !matches!(self, NeedLevel::No)
    }

    /// Whether the plugin declared it needs to REWRITE (prompt axis; `rw`).
    #[must_use]
    pub fn wants_rewrite(self) -> bool {
        matches!(self, NeedLevel::Rw)
    }
}

/// Cryptographic facts retained from the successful admission attempt. Declared publisher
/// names and unverified signature text never populate this proof.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verification {
    /// Canonical key id of the embedded root that authenticated the keys document.
    pub root: Option<String>,
    /// Canonical key ids of the actual satisfying artifact signers.
    pub signers: Vec<String>,
    /// Authenticated keys-document version, absent for configured bare signatures.
    pub keys_version: Option<u64>,
}

/// Three-tier FIPS compliance classification of a plugin under a FIPS crypto backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FipsStatus {
    /// First-party Busbar plugin whose release seal attests the `crypto-graph` and
    /// `fips-verify` gates for the running FIPS backend and whose native stamp does not
    /// require external cryptography.
    FipsVerified,
    /// Known non-FIPS plugin (for example a database store plugin whose native client driver
    /// relies on non-FIPS authentication or cryptography).
    KnownNonFips,
    /// Third-party plugin or unattested release whose FIPS compliance cannot be verified.
    Unverified,
}

impl FipsStatus {
    /// Exact wire/log status string: `"fips_verified"`, `"known_non_fips"`, or `"unverified"`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FipsVerified => "fips_verified",
            Self::KnownNonFips => "known_non_fips",
            Self::Unverified => "unverified",
        }
    }

    /// Whether this status establishes verified FIPS compliance (`true` only for
    /// [`Self::FipsVerified`]).
    #[must_use]
    pub const fn is_compliant(self) -> bool {
        matches!(self, Self::FipsVerified)
    }
}

/// Assessed FIPS compliance classification and operator-facing notice when non-compliant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FipsClassification {
    /// Compliance tier.
    pub status: FipsStatus,
    /// Human-readable reason when `status` is not [`FipsStatus::FipsVerified`].
    pub reason: Option<String>,
}

/// Matches a plugin's canonical name, config alias, or former names against a configured or
/// distribution-supplied table of known non-FIPS plugins and their operator-facing reasons.
#[must_use]
pub fn lookup_known_non_fips<'a>(
    name: &str,
    alias: &str,
    former_names: &[String],
    known: &'a std::collections::BTreeMap<String, String>,
) -> Option<&'a str> {
    std::iter::once(name)
        .chain(std::iter::once(alias))
        .chain(former_names.iter().map(String::as_str))
        .find_map(|candidate| known.get(candidate).map(String::as_str))
}
