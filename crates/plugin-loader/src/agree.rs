// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Contract version, wire fingerprint, and kind-revision agreement checks at plugin load.
//!
//! Release engines accept only released contract lines; dev engines also accept the unreleased tip fingerprint.

use busbar_plugin_sdk::types::KindCode;
use busbar_plugin_sdk::versions::{Additions, Build, Contract, Disagree, Version};

use crate::refusal::{Refusal, RefusalCode};

/// Contract version and wire fingerprint claimed by a plugin image stamp.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Claim {
    pub version: Version,
    pub wire: u64,
}

/// Core and kind contract claims extracted from an image stamp.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Claims {
    pub core: Claim,
    pub kind: KindCode,
    pub of_kind: Claim,
}

/// Negotiated minor contract versions for an admitted plugin image.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Agreed {
    pub kind: KindCode,
    pub core_second: u32,
    pub kind_second: u32,
}

impl Agreed {
    /// Returns true if the image supports a kind feature added in minor version `since`.
    pub fn knows(&self, since: u32) -> bool {
        Contract::knows(self.kind_second, since)
    }
    /// Returns true if the image supports a core feature added in minor version `since`.
    pub fn knows_core(&self, since: u32) -> bool {
        Contract::knows(self.core_second, since)
    }
}

/// Contract disagreement details for a refused plugin image.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Refused {
    pub contract: &'static str,
    pub is_core: bool,
    pub have: Claim,
    pub why: Disagree,
}

impl Refused {
    pub fn have_text(&self) -> String {
        let (name, have) = (self.contract, self.have);
        match self.why {
            Disagree::Fingerprint { .. } => {
                format!("{name} {} wire {:#018x}", have.version, have.wire)
            }
            Disagree::Unreleased { .. } => {
                format!(
                    "built for {name} {}, which is not a released version",
                    have.version
                )
            }
            Disagree::First { .. } | Disagree::Newer { .. } => {
                format!("built for {name} {}", have.version)
            }
            Disagree::Revision { image, .. } | Disagree::RevisionBelow { image, .. } => {
                format!("built for {name} revision {image}")
            }
        }
    }

    pub fn want_text(&self) -> String {
        let name = self.contract;
        match self.why {
            Disagree::First { engine, .. } => format!(
                "this engine speaks {name} {engine}: use the plugin's build for {name} {}",
                engine.first
            ),
            Disagree::Newer { engine, .. } => format!(
                "this engine speaks {name} {engine}: upgrade the engine or use the plugin's build for {name} {engine}"
            ),
            Disagree::Fingerprint { version } => format!(
                "this engine's record of {name} {version}: the plugin was built from an unreleased or altered contract"
            ),
            Disagree::Unreleased { .. } => format!(
                "a released version of {name}: this engine is built for release and loads released builds only"
            ),
            Disagree::Revision { engine, .. } => format!(
                "this engine speaks {name} revision {engine}: upgrade the engine or use the plugin's build for {name} revision {engine}"
            ),
            Disagree::RevisionBelow { floor, .. } => format!(
                "this engine admits {name} revision {floor} and above: rebuild the plugin against {name} revision {floor} or later"
            ),
        }
    }

    /// Converts the disagreement into a structured loader `Refusal`.
    pub fn refusal(&self) -> Refusal {
        let (code, field) = match (self.why, self.is_core) {
            (Disagree::Fingerprint { .. }, true) => (RefusalCode::Layout, "core_layout"),
            (Disagree::Fingerprint { .. }, false) => (RefusalCode::Layout, "layout"),
            (Disagree::Revision { .. } | Disagree::RevisionBelow { .. }, _) => {
                (RefusalCode::KindAbi, "kind_revision")
            }
            (_, true) => (RefusalCode::Mechanism, "core_abi"),
            (_, false) => (RefusalCode::KindAbi, "kind_abi"),
        };
        Refusal::new(code, field, self.have_text(), self.want_text())
    }
}

/// Checks core contract agreement first, then the image's kind contract.
pub fn agree(
    build: Build,
    claims: &Claims,
    core: &Contract,
    kind: &Contract,
) -> Result<Agreed, Refused> {
    for (contract, is_core, have) in [(core, true, claims.core), (kind, false, claims.of_kind)] {
        contract
            .agree(build, have.version, have.wire)
            .map_err(|why| Refused {
                contract: contract.name,
                is_core,
                have,
                why,
            })?;
    }
    Ok(Agreed {
        kind: claims.kind,
        core_second: claims.core.version.second,
        kind_second: claims.of_kind.version.second,
    })
}

/// Validates an image's kind revision against `[floor, engine]` and builds its allowed tag set.
pub fn revised(
    contract: &'static str,
    have: Claim,
    image: u32,
    floor: u32,
    engine: u32,
    base: &'static [u16],
    added: &'static [busbar_plugin_sdk::versions::Added],
) -> Result<Additions, Refused> {
    busbar_plugin_sdk::versions::admit_revision(image, floor, engine).map_err(|why| Refused {
        contract,
        is_core: false,
        have,
        why,
    })?;
    Ok(Additions::for_image(base, added, image))
}

/// Returns `Build::Release` when the `release-engine` feature is enabled, otherwise `Build::Dev`.
pub const fn build() -> Build {
    if cfg!(feature = "release-engine") {
        Build::Release
    } else {
        Build::Dev
    }
}
