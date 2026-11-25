// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Docs truth for the `audit:` block: every key the `### \`audit\`` section of
//! docs/configuration.md documents in its key table is a key the parser accepts (the keys
//! `AuditCfg` writes out), and an unknown audit key is refused. A docs page with no `audit`
//! section passes: the test stops a documented key from outliving the code, it does not require
//! the section. The accepted keys are read from the type's own output through the json facade,
//! so the test names no `serde_json`.

use super::AuditCfg;
use std::collections::BTreeSet;

fn read(path: &str) -> String {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    std::fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("read {path}: {e}"))
}

/// The `### \`audit\`` section of the doc, up to the next `### ` heading; empty when absent.
fn audit_section(doc: &str) -> &str {
    let Some(start) = doc.find("\n### `audit`\n") else {
        return "";
    };
    let rest = &doc[start + 1..];
    let end = rest[4..].find("\n### ").map_or(rest.len(), |i| i + 4);
    &rest[..end]
}

/// The first column of every row of the section's key table (rows that start with "| `").
fn documented_keys(section: &str) -> BTreeSet<String> {
    section
        .lines()
        .filter_map(|l| l.strip_prefix("| `"))
        .filter_map(|l| l.split('`').next())
        .map(str::to_string)
        .collect()
}

/// The keys of the flat `AuditCfg` mapping, read from its json text (`{"key":value,...}`).
fn accepted_keys() -> BTreeSet<String> {
    let text = busbar_contract::json::to_string(&AuditCfg::default()).expect("AuditCfg writes");
    text.trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .split(',')
        .filter_map(|pair| pair.split_once(':'))
        .map(|(k, _)| k.trim().trim_matches('"').to_string())
        .collect()
}

#[test]
fn every_documented_audit_key_is_a_key_the_parser_accepts() {
    let doc = read("docs/configuration.md");
    let documented = documented_keys(audit_section(&doc));
    let accepted = accepted_keys();
    assert!(!accepted.is_empty(), "AuditCfg writes at least one key");
    let stale: Vec<&String> = documented.difference(&accepted).collect();
    assert!(
        stale.is_empty(),
        "docs/configuration.md documents audit keys AuditCfg does not accept: {stale:?} (accepted: {accepted:?})"
    );
}

#[test]
fn an_unknown_audit_key_is_refused() {
    assert!(
        busbar_contract::yaml::from_str::<AuditCfg>("not_an_audit_key: 1\n").is_err(),
        "an unknown audit key is refused"
    );
}
