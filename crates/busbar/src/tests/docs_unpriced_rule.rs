// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! SDK rc.2 (owner ruling M2, d90ca20481): every declared thing may stay unpriced. It is recorded,
//! not billed, and never refuses a configuration. The price-required refusal of INTERFACE-MOVE
//! row 10 (a present rate card leaving a price-required class unpriced fails boot, apply and reload
//! with BUSBAR-3118; `UC_PRICE_OPTIONAL` classes may stay unpriced) is retired, so no page under
//! `docs/` may describe it as current.

use std::path::{Path, PathBuf};

/// Words of the retired rule. The rule split declared classes into price-required and
/// price-optional ones; there is one kind now, so neither word has a place in the docs.
const RETIRED: [&str; 3] = ["price-required", "price-optional", "uc_price_optional"];

fn docs_pages(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            docs_pages(&path, out);
        } else if path
            .extension()
            .is_some_and(|ext| ext == "md" || ext == "json")
        {
            out.push(path);
        }
    }
}

#[test]
fn test_docs_do_not_state_the_retired_price_required_refusal() {
    let docs = PathBuf::from(env!("BUSBAR_CORE_DIR")).join("../../docs");
    let mut pages = Vec::new();
    docs_pages(&docs, &mut pages);
    assert!(!pages.is_empty(), "no pages found under {}", docs.display());
    let mut hits = Vec::new();
    for page in pages {
        let text = std::fs::read_to_string(&page)
            .unwrap_or_else(|e| panic!("read {}: {e}", page.display()))
            .to_lowercase()
            .replace(['*', '`'], " ");
        let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
        for word in RETIRED {
            if flat.contains(word) {
                hits.push(format!("{}: `{word}`", page.display()));
            }
        }
    }
    assert!(
        hits.is_empty(),
        "docs state the retired price-required refusal (SDK rc.2: an unpriced thing is recorded, \
         not billed, and never refuses a configuration):\n{}",
        hits.join("\n")
    );
}
