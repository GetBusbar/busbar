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

#[cfg(test)]
mod tests {
    use super::*;
    use busbar_plugin_sdk::versions::Line;

    const fn v(first: u32, second: u32) -> Version {
        Version { first, second }
    }

    const CORE: Contract = Contract {
        name: "core",
        speaks: v(3, 1),
        wire: 0xC1,
        released: &[
            Line {
                version: v(3, 0),
                wire: 0xC0,
            },
            Line {
                version: v(3, 1),
                wire: 0xC1,
            },
        ],
        stamped: &[],
    };

    const TRANSPORT: Contract = Contract {
        name: "transport",
        speaks: v(2, 3),
        wire: 0x73,
        released: &RELEASED,
        stamped: &[],
    };

    const TRANSPORT_AT_LABEL: Contract = Contract {
        name: "transport",
        speaks: v(2, 4),
        wire: 0x7D,
        released: &RELEASED,
        stamped: &[],
    };

    const RELEASED: [Line; 4] = [
        Line {
            version: v(2, 0),
            wire: 0x70,
        },
        Line {
            version: v(2, 1),
            wire: 0x71,
        },
        Line {
            version: v(2, 2),
            wire: 0x72,
        },
        Line {
            version: v(2, 3),
            wire: 0x73,
        },
    ];

    fn claims(core: (u32, u32, u64), kind: (u32, u32, u64)) -> Claims {
        let claim = |(first, second, wire)| Claim {
            version: v(first, second),
            wire,
        };
        Claims {
            core: claim(core),
            kind: KindCode::Transport,
            of_kind: claim(kind),
        }
    }

    #[test]
    fn an_older_second_number_loads_and_is_remembered() {
        let agreed = agree(
            Build::Release,
            &claims((3, 0, 0xC0), (2, 1, 0x71)),
            &CORE,
            &TRANSPORT,
        )
        .unwrap();
        assert_eq!((agreed.core_second, agreed.kind_second), (0, 1));
        assert!(agreed.knows(1) && !agreed.knows(2));
        assert!(agreed.knows_core(0) && !agreed.knows_core(1));
    }

    #[test]
    fn a_newer_kind_is_refused_naming_both_numbers() {
        let no = agree(
            Build::Release,
            &claims((3, 1, 0xC1), (2, 4, 0x74)),
            &CORE,
            &TRANSPORT,
        )
        .unwrap_err();
        assert!(matches!(no.why, Disagree::Newer { .. }));
        assert_eq!(no.have_text(), "built for transport 2.4");
        assert_eq!(
            no.want_text(),
            "this engine speaks transport 2.3: upgrade the engine or use the plugin's build for transport 2.3"
        );
    }

    #[test]
    fn a_newer_core_is_refused_before_the_kind_is_read() {
        let no = agree(
            Build::Release,
            &claims((3, 2, 0xC2), (9, 9, 0)),
            &CORE,
            &TRANSPORT,
        )
        .unwrap_err();
        assert!(no.is_core);
        assert!(matches!(no.why, Disagree::Newer { .. }));
        assert_eq!(no.have_text(), "built for core 3.2");
        assert!(no.want_text().starts_with("this engine speaks core 3.1"));
    }

    #[test]
    fn another_first_number_is_refused_naming_both_numbers() {
        let no = agree(
            Build::Release,
            &claims((3, 1, 0xC1), (1, 0, 0x10)),
            &CORE,
            &TRANSPORT,
        )
        .unwrap_err();
        assert!(matches!(no.why, Disagree::First { .. }));
        assert_eq!(no.have_text(), "built for transport 1.0");
        assert_eq!(
            no.want_text(),
            "this engine speaks transport 2.3: use the plugin's build for transport 2"
        );
        let no = agree(
            Build::Release,
            &claims((2, 0, 0xB0), (2, 3, 0x73)),
            &CORE,
            &TRANSPORT,
        )
        .unwrap_err();
        assert!(no.is_core);
        assert!(matches!(no.why, Disagree::First { .. }));
    }

    #[test]
    fn a_released_line_with_another_fingerprint_is_an_altered_contract() {
        let no = agree(
            Build::Release,
            &claims((3, 1, 0xC1), (2, 2, 0xBAD)),
            &CORE,
            &TRANSPORT,
        )
        .unwrap_err();
        assert_eq!(no.why, Disagree::Fingerprint { version: v(2, 2) });
        assert!(no.want_text().ends_with("unreleased or altered contract"));
        assert!(no.have_text().starts_with("transport 2.2 wire 0x"));
    }

    #[test]
    fn a_dev_engine_at_the_label_loads_a_dev_stamp() {
        let dev_stamp = claims((3, 1, 0xC1), (2, 4, 0x7D));
        let agreed = agree(Build::Dev, &dev_stamp, &CORE, &TRANSPORT_AT_LABEL).unwrap();
        assert_eq!(agreed.kind_second, 4);
    }

    #[test]
    fn an_engine_built_for_release_refuses_a_dev_stamp() {
        let dev_stamp = claims((3, 1, 0xC1), (2, 4, 0x7D));
        let no = agree(Build::Release, &dev_stamp, &CORE, &TRANSPORT_AT_LABEL).unwrap_err();
        assert_eq!(no.why, Disagree::Unreleased { version: v(2, 4) });
        assert_eq!(
            no.have_text(),
            "built for transport 2.4, which is not a released version"
        );
        let no = agree(Build::Release, &dev_stamp, &CORE, &TRANSPORT).unwrap_err();
        assert!(matches!(no.why, Disagree::Newer { .. }));
    }

    #[test]
    fn a_dev_stamp_from_another_label_is_refused_as_altered() {
        let stale = claims((3, 1, 0xC1), (2, 4, 0x7E));
        let no = agree(Build::Dev, &stale, &CORE, &TRANSPORT_AT_LABEL).unwrap_err();
        assert_eq!(no.why, Disagree::Fingerprint { version: v(2, 4) });
    }

    #[test]
    fn a_dev_engine_still_loads_every_released_line() {
        for line in RELEASED {
            let image = claims(
                (3, 0, 0xC0),
                (line.version.first, line.version.second, line.wire),
            );
            assert!(agree(Build::Dev, &image, &CORE, &TRANSPORT_AT_LABEL).is_ok());
        }
    }

    #[test]
    fn the_refusal_keeps_the_existing_codes() {
        let no = agree(
            Build::Release,
            &claims((3, 1, 0xC1), (2, 9, 0)),
            &CORE,
            &TRANSPORT,
        )
        .unwrap_err();
        assert_eq!(no.refusal().code, RefusalCode::KindAbi);
        let no = agree(
            Build::Release,
            &claims((4, 0, 0), (2, 0, 0x70)),
            &CORE,
            &TRANSPORT,
        )
        .unwrap_err();
        assert_eq!(no.refusal().code, RefusalCode::Mechanism);
        let no = agree(
            Build::Release,
            &claims((3, 1, 0xBAD), (2, 0, 0x70)),
            &CORE,
            &TRANSPORT,
        )
        .unwrap_err();
        assert_eq!(no.refusal().code, RefusalCode::Layout);
    }
}
