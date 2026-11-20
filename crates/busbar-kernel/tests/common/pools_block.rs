// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! ROOT-TERM-CUT (DESIGN-REFINE G1/G2/G4): the llm plane's root term is `pools:`. Its block holds
//! what 1.5.5 wrote at the root: `models:`, each pool as a top-level entry, `rate_card:` (lanes
//! priced by `units.<class>`) and `fees: { per_request }`. The integration-test twin of the kernel
//! lib tests' `crate::tests::{POOLS, with_pools_plane}`.

use busbar_kernel::config::grammar::{Item, ItemKind, Standing};
use busbar_kernel::config::Grammar;

/// The llm plane's root term.
pub const POOLS: &str = "pools";

/// `grammar` admitting each plane `(root term, instance)`: the plane's section is written under its
/// root term (G2), and its instance name stays its identity.
pub fn with_planes(grammar: Grammar, planes: &[(&str, &str)]) -> Grammar {
    grammar
        .with_items(
            planes
                .iter()
                .map(|(_, instance)| Item {
                    kind: ItemKind::Section,
                    name: (*instance).to_owned(),
                    module: format!("stub-{instance}"),
                    image: "linked".into(),
                    standing: Standing::Counts,
                })
                .collect(),
        )
        .with_section_keys(
            planes
                .iter()
                .map(|(key, instance)| ((*key).to_owned(), (*instance).to_owned())),
        )
}
