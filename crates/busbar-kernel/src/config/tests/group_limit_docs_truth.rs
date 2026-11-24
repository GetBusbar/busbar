// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Check backticked removed group-limit names and names beginning with `tokens_` in the operator
//! docs. Current keys and metrics pass. A removed name must appear in a sentence that describes
//! its removal.

use super::group_limit_removed_keys::{REMOVED_BUDGET_OPTIONS, REMOVED_METRICS};
use super::*;

/// The 1.6.0 section of the changelog: from its heading to the next release heading.
fn changelog_1_6_0(changelog: &str) -> &str {
    let start = changelog
        .find("\n## [1.6.0]")
        .expect("CHANGELOG.md has a [1.6.0] section");
    let rest = &changelog[start + 1..];
    let end = rest[3..].find("\n## [").map_or(rest.len(), |i| i + 3);
    &rest[..end]
}

/// Every backticked word in `text` with the sentence it stands in (whitespace collapsed).
fn backticked_with_sentence(text: &str) -> Vec<(String, String)> {
    let flat = text.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut found = Vec::new();
    for sentence in flat.split(". ") {
        for (i, part) in sentence.split('`').enumerate() {
            if i % 2 == 1 && !part.is_empty() && !part.contains(' ') {
                found.push((part.to_string(), sentence.to_string()));
            }
        }
    }
    found
}

fn says_removed(sentence: &str) -> bool {
    let s = sentence.to_ascii_lowercase();
    ["removed", "no longer", "is gone", "are gone", "refused"]
        .iter()
        .any(|w| s.contains(w))
}

/// The 1.5.5 export field names that begin with `tokens_` and are no group-limit name, each with
/// the 1.6.0 name it moved to (CHANGELOG "export field names are kind-generic"). Such a name passes
/// only in a sentence that also names its 1.6.0 replacement, i.e. a sentence stating the rename.
const RENAMED_EXPORT_FIELDS: [(&str, &str); 2] =
    [("tokens_in", "units_in"), ("tokens_out", "units_out")];

fn states_export_rename(word: &str, sentence: &str) -> bool {
    RENAMED_EXPORT_FIELDS
        .iter()
        .any(|(old, new)| *old == word && sentence.contains(&format!("`{new}`")))
}

fn check(file: &str, text: &str) {
    let removed: Vec<&str> = REMOVED_METRICS
        .iter()
        .copied()
        .chain(REMOVED_BUDGET_OPTIONS.iter().map(|(k, _)| *k))
        .collect();
    for (word, sentence) in backticked_with_sentence(text) {
        let known = LIMIT_KEYS.contains(&word.as_str()) || LimitMetric::from_key(&word).is_some();
        if known || states_export_rename(&word, &sentence) {
            continue;
        }
        let is_removed = removed.contains(&word.as_str());
        let looks_like_limit_name = is_removed || word.starts_with("tokens_");
        if !looks_like_limit_name {
            continue;
        }
        assert!(
            is_removed && says_removed(&sentence),
            "{file}: `{word}` is not a group-limit key or metric the parser accepts, and the \
             sentence does not say it was removed: {sentence}"
        );
    }
}

#[test]
fn docs_describe_removed_limits_and_use_known_tokens_names() {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let read =
        |p: &str| std::fs::read_to_string(root.join(p)).unwrap_or_else(|e| panic!("read {p}: {e}"));
    let changelog = read("CHANGELOG.md");
    check("CHANGELOG.md [1.6.0]", changelog_1_6_0(&changelog));
    check("docs/configuration.md", &read("docs/configuration.md"));
    check("config.yaml", &read("config.yaml"));
}
