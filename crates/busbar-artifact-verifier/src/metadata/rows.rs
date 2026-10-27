// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// Hook manifest declared access level (`no < ro < rw`).
/// `rw` only rewrites on the `prompt` axis; on `user` it reads as at least `ro`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NeedLevel {
    #[default]
    No,
    Ro,
    Rw,
}

impl NeedLevel {
    #[must_use]
    pub fn wants_read(self) -> bool {
        !matches!(self, NeedLevel::No)
    }

    #[must_use]
    pub fn wants_rewrite(self) -> bool {
        matches!(self, NeedLevel::Rw)
    }
}

/// Cryptographic proof retained from admission; never populated from unverified claims.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Verification {
    pub root: Option<String>,
    pub signers: Vec<String>,
    /// Absent for configured bare signatures.
    pub keys_version: Option<u64>,
}

/// Three-tier FIPS compliance classification of a plugin under a FIPS backend.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FipsStatus {
    /// First-party plugin with attested `crypto-graph` and `fips-verify` gates and no external crypto.
    FipsVerified,
    KnownNonFips,
    Unverified,
}

impl FipsStatus {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::FipsVerified => "fips_verified",
            Self::KnownNonFips => "known_non_fips",
            Self::Unverified => "unverified",
        }
    }

    #[must_use]
    pub const fn is_compliant(self) -> bool {
        matches!(self, Self::FipsVerified)
    }
}

/// Assessed FIPS compliance classification and operator-facing notice when non-compliant.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FipsClassification {
    pub status: FipsStatus,
    pub reason: Option<String>,
}

/// Matches a plugin's name, alias, or former names against a table of known non-FIPS plugins.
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
