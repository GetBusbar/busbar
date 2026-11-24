// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use super::hook_schema_selection;

#[test]
fn archive_hook_reports_manifest_schema_and_provenance() {
    let manifest_schema = serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "properties": {"order": {"type": "array"}},
    });
    let signed_schema = manifest_schema.to_string();
    let got = hook_schema_selection(
        "fallback-hook",
        Some(&signed_schema),
        false,
        "trusted",
        Some("hook"),
        Some(false),
    );
    assert_eq!(
        got["source"], "manifest",
        "an archive row supplies the manifest baseline: {got}"
    );
    assert_eq!(
        got["schema"], manifest_schema,
        "the ACTUAL manifest schema comes back, not just a source label: {got}"
    );
    assert_eq!(got["schema_error"], serde_json::Value::Null);
}

#[test]
fn linked_hook_reports_statement_schema_and_provenance() {
    let got = hook_schema_selection(
        "linked",
        Some("false"),
        true,
        "trusted",
        Some("hook"),
        Some(false),
    );
    assert_eq!(got["schema"], false);
    assert_eq!(got["source"], "statement");
}
