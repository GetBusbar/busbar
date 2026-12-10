// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

/// Public configuration facts projected from a validated Statement, never plugin settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConfigurationDeclaration {
    /// False means the declaration could be read but its section/claim structure is invalid.
    pub valid: bool,
    pub sections: Vec<(String, u32)>,
    pub claims: Vec<String>,
}

impl ConfigurationDeclaration {
    pub fn from_statement(statement: &busbar_contract::rendering::Read) -> Self {
        use busbar_contract::kinds::codes::KindCode;
        use busbar_contract::plugin_settings::sugar_words::{
            check_statement_sections, SECTION_SELECTS,
        };
        let sections = &statement.sections;
        let valid = check_statement_sections(sections).is_ok()
            && (!sections
                .iter()
                .any(|(_, flags)| flags & SECTION_SELECTS != 0)
                || statement.kind == KindCode::Plane as u32)
            && (statement.claims.is_empty() || statement.kind == KindCode::Transport as u32)
            && statement.claims.iter().all(|claim| !claim.is_empty());
        Self {
            valid,
            sections: statement.sections.clone(),
            claims: statement.claims.clone(),
        }
    }
}

/// What a plugin's signed manifest states, as the operator surface reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Stated {
    /// The canonical name.
    pub name: String,
    /// The alias.
    pub alias: String,
    /// The kind word.
    pub kind: String,
    /// The version.
    pub version: String,
    /// Whether the exact manifest carries signature text; not a verification claim.
    pub signature_present: bool,
    /// The publisher.
    pub publisher: String,
    /// The kind's ABI version as the manifest states it.
    pub abi_version: u32,
    /// The settings schema the manifest states, as signed text.
    pub settings_schema: Option<String>,
    /// Section and claim declarations; absent for legacy manifests.
    pub configuration: Option<ConfigurationDeclaration>,
}

/// How the trust policy judged a tarball.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Judged {
    /// A valid signature from a trusted key, naming its publisher.
    Trusted {
        /// The publisher the signature names.
        publisher: String,
    },
    /// Not trusted, permitted by an explicit `plugins.trust` opt-in.
    Allowed,
    /// Refused by the trust policy, in the evaluator's words.
    Rejected {
        /// Why.
        reason: String,
    },
}

/// Why an admission refused, in the class the operator surface answers it with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Refusal {
    /// The request is malformed: the policy does not resolve, the tarball does not unpack, the
    /// manifest is incomplete (`400`).
    Validation(String),
    /// The request conflicts with the running posture or the installed set (`409`).
    Conflict(String),
    /// The trust policy refused the image itself: no trusted signature, an unknown or revoked
    /// publisher, an anti-downgrade floor, an expired seal (`409`). A refusal like any other;
    /// distinct only so the operator surface answers it with its declared reason.
    Untrusted(String),
    /// The upload's name or alias collides with a different installed plugin file (`409`).
    /// Distinct only so the operator surface answers it with its declared reason.
    Collision(String),
    /// The admission cannot answer now and the caller may retry (`503` with `Retry-After`): a plugin inspection
    /// is busy, past its deadline, or at its cap (DES-443 r3).
    Unavailable {
        /// What the operator reads.
        text: String,
        /// The `Retry-After` delay, in seconds.
        retry_after_s: u32,
    },
}

/// What one plugin inspection did, for its `plugin.inspect` audit row (DES-443 r3 §5).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InspectOutcome {
    /// The image's sha256, hex.
    pub sha256: String,
    /// Whether this inspection opened the image.
    pub opened: bool,
    /// `cached`, `unloaded`, `pinned`, `late`, `refused`, or `manifest` (shown from its manifest alone, never
    /// loaded).
    pub outcome: &'static str,
    /// Why, for a refusal, a pin or a late completion.
    pub reason: Option<String>,
}

/// One inspection: its answer, and the audit facts of the load it made (none for an implementation that never
/// loads an image).
pub type Inspection = (
    Result<(Stated, Judged, busbar_contract::plugin_rows::Verification), Refusal>,
    Option<InspectOutcome>,
);

/// One tarball of the plugins directory, as the manifest-only inventory reads it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inventoried {
    /// The tarball's file name.
    pub file: String,
    /// Its manifest, `None` when the tarball or manifest is invalid (see `status`).
    pub stated: Option<Stated>,
    /// The signature column: `first-party` / `publisher:<name>` / `unsigned (allowed)` / … .
    pub signature: String,
    /// The status column: `ready` / `SKIPPED: <reason>` / `REJECTED: <reason>` / `INVALID: …`.
    pub status: String,
}

/// An upload the admission accepted (structure, trust, conflict and the one-version rule).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Admitted {
    /// What the manifest states.
    pub stated: Stated,
    /// The trust verdict: [`Judged::Trusted`] or [`Judged::Allowed`].
    pub judged: Judged,
    /// Actual cryptographic proof from the same evaluation; empty for unverified admission.
    pub verification: busbar_contract::plugin_rows::Verification,
    /// An admitted image already serves this identity at this version: nothing is to be
    /// written.
    pub already_served: bool,
}

pub trait PluginAdmission: Send + Sync {
    /// Cached admission facts only. Discovery must not open or call a plugin door.
    fn loaded_configuration(
        &self,
        _registry: &dyn busbar_contract::plugin_rows::PluginRows,
        _name: &str,
    ) -> Option<ConfigurationDeclaration> {
        None
    }

    fn bootstrap_probe_selected(
        &self,
        _tarball: &[u8],
        _config_path: &std::path::Path,
    ) -> Result<bool, Refusal> {
        Err(Refusal::Validation(
            "no bootstrap selection proof is installed".into(),
        ))
    }

    fn is_tarball(&self, file: &str) -> bool;

    fn max_tarball_bytes(&self) -> u64;

    fn restart_default(&self, kind: &str) -> bool;

    fn policy_resolves(&self, cfg: &crate::config::PluginsCfg) -> Result<(), String>;

    fn inventory(
        &self,
        dir: &std::path::Path,
        cfg: &crate::config::PluginsCfg,
    ) -> Result<Vec<Inventoried>, String>;

    fn admit_upload(
        &self,
        dir: &std::path::Path,
        file: &str,
        tarball: &[u8],
        cfg: &crate::config::PluginsCfg,
    ) -> Result<Admitted, Refusal>;

    fn inspect(
        &self,
        tarball: &[u8],
        cfg: &crate::config::PluginsCfg,
    ) -> Result<(Stated, Judged), Refusal>;

    /// Inspect prospective bytes and retain the proof from that same evaluation. Implementations
    /// without cryptographic evidence return an empty proof, never inferred publisher identities.
    fn inspect_with_verification(
        &self,
        tarball: &[u8],
        cfg: &crate::config::PluginsCfg,
    ) -> Result<(Stated, Judged, busbar_contract::plugin_rows::Verification), Refusal> {
        self.inspect(tarball, cfg)
            .map(|(stated, judged)| (stated, judged, Default::default()))
    }

    /// Read installed artifact facts under boot-time expiry policy, retaining hard trust gates.
    fn inspect_installed_with_verification(
        &self,
        tarball: &[u8],
        cfg: &crate::config::PluginsCfg,
    ) -> Result<(Stated, Judged, busbar_contract::plugin_rows::Verification), Refusal> {
        self.inspect_with_verification(tarball, cfg)
    }

    /// Inspect for an operator request by `principal` (DES-443 r3 §5): the answer and the audit facts of the
    /// load it made. `installed` selects the installed-artifact policy. An inspection that finishes after its
    /// request answered 503 is audited by the implementation, with the same principal and outcome `late`.
    fn inspect_audited(
        &self,
        tarball: &[u8],
        cfg: &crate::config::PluginsCfg,
        installed: bool,
        principal: &str,
    ) -> Inspection {
        let _ = principal;
        let answer = if installed {
            self.inspect_installed_with_verification(tarball, cfg)
        } else {
            self.inspect_with_verification(tarball, cfg)
        };
        (answer, None)
    }

    fn rollback_target(
        &self,
        file: &str,
        bytes: &[u8],
        cfg: &crate::config::PluginsCfg,
    ) -> Result<Stated, Refusal>;

    /// Assessed FIPS compliance classification for `tarball` under `cfg` when a FIPS backend is
    /// active (`None` on non-FIPS builds or malformed archives).
    fn fips_classification(
        &self,
        _tarball: &[u8],
        _cfg: &crate::config::PluginsCfg,
    ) -> Option<busbar_contract::plugin_rows::FipsClassification> {
        None
    }

    /// Assessed FIPS compliance classification for a compiled-in/installed plugin named `name`
    /// under an active FIPS backend (`None` on non-FIPS builds).
    fn built_in_fips_classification(
        &self,
        _name: &str,
    ) -> Option<busbar_contract::plugin_rows::FipsClassification> {
        None
    }
}
