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
        busbar_contract::plugin_rows::Provenance::Directory,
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
        busbar_contract::plugin_rows::Provenance::Bundled,
        "trusted",
        Some("hook"),
        Some(false),
    );
    assert_eq!(got["schema"], false);
    assert_eq!(got["source"], "statement");
}

/// G07a (S11 one-arrival): the plugin view reports the loader's one provenance value for both arrivals; core-admin
/// reads the report words off that value and tests no arrival of its own.
#[test]
fn the_view_reports_the_loader_provenance_for_both_arrivals() {
    use busbar_contract::plugin_rows::Provenance;
    for (provenance, schema_source, configuration_source) in [
        (Provenance::Bundled, "statement", "linked_statement"),
        (Provenance::Directory, "manifest", "loaded_manifest"),
    ] {
        let got = hook_schema_selection(
            "hook",
            Some("{\"type\":\"object\"}"),
            provenance,
            "trusted",
            Some("hook"),
            Some(false),
        );
        assert_eq!(got["source"], schema_source, "{provenance:?}: {got}");
        assert_eq!(provenance.schema_source(), schema_source);
        assert_eq!(provenance.configuration_source(), configuration_source);
        let declaration = busbar_kernel::admission::ConfigurationDeclaration {
            valid: true,
            sections: Vec::new(),
            claims: Vec::new(),
        };
        let configuration = crate::v1::plugin_configuration::configuration(
            "transport",
            Some(&declaration),
            provenance.configuration_source(),
            true,
        );
        assert_eq!(
            configuration.declaration_source, configuration_source,
            "{provenance:?}"
        );
    }
}
