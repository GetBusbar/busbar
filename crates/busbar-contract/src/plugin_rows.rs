// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE PLUGIN ROWS, AS THE KERNEL READS THEM (`BUSBAR-1.6.0.md` THE DESIGN, "One dispatcher" and

use std::any::Any;
use std::sync::Arc;

pub use busbar_artifact_verifier::metadata::rows::{
    lookup_known_non_fips, FipsClassification, FipsStatus, NeedLevel,
};

/// Whether the linked cryptographic backend is an active FIPS-validated module (`!EXTERNAL_PLUGINS`
/// or `VALIDATED_MODE`).
#[must_use]
pub const fn is_fips_backend() -> bool {
    !crate::crypto::EXTERNAL_PLUGINS || crate::crypto::VALIDATED_MODE
}

/// How a row came to be admitted: a valid signature from a trusted key, or an explicit operator
/// opt-in (`plugins.trust`) for one that is not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trust {
    /// A valid signature from a trusted key (a linked row is trusted as the build's own).
    Trusted {
        /// The publisher the signature names.
        publisher: String,
        /// Signed by the embedded busbar release key.
        first_party: bool,
    },
    /// Not trusted, permitted by an explicit opt-in: why, in the trust evaluator's words.
    Allowed {
        /// The opt-in's reason.
        reason: String,
        /// The `plugins.trust` setting that admitted it: `allow_untrusted`.
        setting: &'static str,
    },
}

pub use busbar_artifact_verifier::metadata::rows::Verification;

/// Where an admitted image came from, stated once by the loader when it builds the row (rule 4: one form).
/// Readers report it through the words below and branch on nothing else (core-boundary S11 one-arrival).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Provenance {
    /// Built into this binary.
    Bundled,
    /// Admitted from the plugins directory.
    Directory,
}

impl Provenance {
    /// The admin view's configuration declaration source word (1.5.5 operator wire text, unchanged).
    #[must_use]
    pub const fn configuration_source(self) -> &'static str {
        match self {
            Self::Bundled => "linked_statement",
            Self::Directory => "loaded_manifest",
        }
    }

    /// The admin view's schema source word (operator wire text, unchanged).
    #[must_use]
    pub const fn schema_source(self) -> &'static str {
        match self {
            Self::Bundled => "statement",
            Self::Directory => "manifest",
        }
    }
}

/// One admitted row, as its signed manifest states it (a linked row states what a release-signed
/// tarball of it would).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Row {
    /// The tarball filename (diagnostics only; identity is the manifest). A linked row's is
    /// `(linked)`.
    pub file: String,
    /// The word the row is registered under: its alias for a row keyed by its alias, its canonical
    /// name otherwise. What a refusal names the row by, and the one key a secret module's open
    /// settings are filed under.
    pub key: String,
    /// The plugin's canonical name.
    pub name: String,
    /// The alias configuration may name it by.
    pub alias: String,
    /// Its kind word (`abi::mechanism::kind`).
    pub kind: String,
    /// Its version.
    pub version: String,
    /// Its kind's ABI version as the manifest states it.
    pub abi_version: u32,
    /// How it was admitted.
    pub trust: Trust,
    /// Whether what it holds is lost on restart (a store's own statement).
    pub ephemeral: bool,
    /// Where the image came from, as the loader stated it.
    pub provenance: Provenance,
    /// A hook's declared prompt need.
    pub needs_prompt: NeedLevel,
    /// A hook's declared caller-identity need.
    pub needs_user: NeedLevel,
    /// The settings schema the manifest states, as signed text (`None`: none stated).
    pub settings_schema: Option<String>,
}

/// A plugin present in the plugins directory but not admitted (the trust policy skipped it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Skipped {
    /// The tarball filename.
    pub file: String,
    /// The canonical name its manifest states.
    pub name: String,
    /// The alias its manifest states.
    pub alias: String,
    /// Why it was skipped, in the trust evaluator's words. They embed manifest bytes, so nothing
    /// may parse them or put them on the audit chain: [`Skipped::code`] is the structured why.
    pub reason: String,
    /// Why it was skipped, as the trust evaluator's category: `unsigned`, `tampered`,
    /// `unknown_publisher`, `anti_downgrade`, `untrusted_floored`, `egress_grant`, `retired_key`,
    /// `revoked`, `superseded`, `external_crypto` (not busbar's own release, on a FIPS crypto
    /// backend) or `crypto_unattested` (busbar's own release, on a FIPS crypto backend, whose
    /// release seal does not attest the crypto-graph and fips-verify gates).
    pub code: &'static str,
}

/// One build's plugin rows (see the module doc).
pub trait PluginRows: Send + Sync + std::fmt::Debug {
    /// The admitted row `name_or_alias` resolves to (canonical name first, then alias).
    fn resolve(&self, name_or_alias: &str) -> Option<Row>;

    /// SHA-256 of the exact admitted archive from which the retained native image was read.
    fn archive_sha256(&self, _name_or_alias: &str) -> Option<String> {
        None
    }

    /// Whether the admitted image carried signature text; presence alone is not trust.
    fn signature_present(&self, _name_or_alias: &str) -> bool {
        false
    }

    /// Retained proof of the admission of this loaded generation; does not re-admit disk bytes.
    fn verification(&self, _name_or_alias: &str) -> Option<Verification> {
        None
    }

    /// FIPS compliance classification for the plugin answering `name_or_alias` under an active FIPS
    /// backend (`None` on non-FIPS builds or when absent).
    fn fips_status(&self, _name_or_alias: &str) -> Option<FipsClassification> {
        None
    }

    /// Why `name_or_alias` resolves to nothing, when a SKIPPED plugin matches it.
    fn unresolved_reason(&self, name_or_alias: &str) -> Option<Skipped>;

    /// Every row the plugins DIRECTORY admitted, in scan order.
    fn loadable(&self) -> Vec<Row>;

    /// Every row this build links, in registration order.
    fn linked(&self) -> Vec<Row>;

    /// Every skipped plugin.
    fn skipped(&self) -> Vec<Skipped>;

    /// Why no secret plugin answers `name_or_alias` on the secret axis, in the registry's words.
    fn secret_refusal(&self, name_or_alias: &str) -> String;

    /// Why no `kind` plugin answers `name_or_alias` on that kind's axis, in the registry's words:
    fn kind_refusal(&self, kind: &str, purpose: &str, name_or_alias: &str) -> String;

    /// The secret reference keys the row `name_or_alias` resolves to states in its Statement
    fn secret_slots(&self, name_or_alias: &str) -> Vec<String>;

    /// The REFERENCE-CAPABLE, NOT-SECRET settings paths the row `name_or_alias` resolves to states
    fn reference_slots(&self, name_or_alias: &str) -> Vec<String> {
        let _ = name_or_alias;
        Vec::new()
    }

    /// The rows as the composition root's own type, for the root's per-kind axes over them.
    fn as_any(&self) -> &dyn Any;

    /// [`Self::as_any`], owned.
    fn into_any(self: Arc<Self>) -> Arc<dyn Any + Send + Sync>;
}

#[cfg(test)]
#[path = "tests/plugin_rows_tests.rs"]
mod tests;
