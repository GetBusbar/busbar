// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THREAT_MODEL.md names the files and tests that enforce each mitigation. A path that moved or
//! was deleted leaves the claim pointing at nothing, so every repo path the document cites must
//! exist. Paths in other repositories are written without a `crates/`, `docs/`, `dist/` or
//! `tests/` prefix and are not checked here.

use crate::walk;

const ROOTS: [&str; 4] = ["crates/", "docs/", "dist/", "tests/"];

fn cited_paths(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find('`') {
        let after = &rest[start + 1..];
        let Some(end) = after.find('`') else { break };
        out.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
    let mut rest = text;
    while let Some(start) = rest.find("](") {
        let after = &rest[start + 2..];
        let Some(end) = after.find(')') else { break };
        out.push(after[..end].to_string());
        rest = &after[end + 1..];
    }
    out.into_iter()
        .map(|t| t.split('#').next().unwrap_or("").to_string())
        .filter(|t| !t.contains(char::is_whitespace) && !t.contains("::"))
        .filter(|t| {
            ROOTS.iter().any(|r| t.starts_with(r))
                || (!t.contains("://")
                    && !t.contains('/')
                    && [".md", ".toml"].iter().any(|e| t.ends_with(e)))
        })
        .collect()
}

#[test]
fn every_path_threat_model_cites_exists() {
    let root = walk::repo();
    let text = std::fs::read_to_string(root.join("THREAT_MODEL.md")).expect("THREAT_MODEL.md");
    let paths = cited_paths(&text);
    assert!(
        paths.len() > 20,
        "found only {} cited paths: the extractor is broken",
        paths.len()
    );
    let missing: Vec<&String> = paths.iter().filter(|p| !root.join(p).exists()).collect();
    assert!(
        missing.is_empty(),
        "THREAT_MODEL.md cites paths that do not exist: {missing:#?}"
    );
}

#[test]
fn threat_model_links_the_docs_site_not_github() {
    let root = walk::repo();
    let text = std::fs::read_to_string(root.join("THREAT_MODEL.md")).expect("THREAT_MODEL.md");
    assert!(
        !text.contains("](https://github.com/"),
        "THREAT_MODEL.md is synced to the docs site: link the docs site, not github.com"
    );
}
