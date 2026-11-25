// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The generator against the committed `dist/default/openapi.json` (the document the product serves).
//! The generator is `busbar_openapi_gen::openapi_doc()`; this process seats no plane, so only what
//! planes do not shape is compared here: the operations core itself declares and the closed tables
//! (reasons, plugin refusals, unit reasons, audit actions). The byte-for-byte comparison with the
//! distribution's planes seated is dist/default's `served_openapi_equals_committed_file`.
//!
//! Read through the JSON facade (`busbar_contract::json`): the generated side is
//! `busbar_openapi_gen::openapi_doc_json()`, the generator's written text read back by the facade, so
//! both sides hold the numbers the committed file spells.

use busbar_contract::json::{self, JsonContainerTrait as _, JsonValueTrait as _};

fn committed() -> json::Value {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dist/default/openapi.json");
    let text = std::fs::read(&path)
        .unwrap_or_else(|e| panic!("read the committed document {}: {e}", path.display()));
    json::parse_value(&text).expect("the committed document parses")
}

/// The value as text with every object's members in key order, so two trees compare equal exactly
/// when they hold the same members whatever order their objects were written in.
fn canon(value: &json::Value) -> String {
    if let Some(members) = value.as_object() {
        let mut sorted: Vec<(&str, &json::Value)> = members.iter().collect();
        sorted.sort_by(|a, b| a.0.cmp(b.0));
        let parts: Vec<String> = sorted
            .into_iter()
            .map(|(key, member)| format!("{key:?}:{}", canon(member)))
            .collect();
        return format!("{{{}}}", parts.join(","));
    }
    if let Some(items) = value.as_array() {
        let parts: Vec<String> = items.iter().map(canon).collect();
        return format!("[{}]", parts.join(","));
    }
    json::to_string(value).unwrap_or_default()
}

#[test]
fn openapi_json_matches_committed_file() {
    let generated = busbar_openapi_gen::openapi_doc_json();
    let committed = committed();

    assert_eq!(canon(&generated["openapi"]), canon(&committed["openapi"]));
    assert_eq!(
        canon(&generated["info"]["version"]),
        canon(&committed["info"]["version"])
    );

    // The closed tables are core's alone: a code that adds a reason, a refusal or an audit action
    // without regenerating the committed file fails here, not at the next release.
    for table in [
        "x-busbar-reasons",
        "x-busbar-plugin-refusals",
        "x-busbar-unit-reasons",
        "x-busbar-audit-actions",
    ] {
        assert_eq!(
            canon(&generated["components"][table]),
            canon(&committed["components"][table]),
            "components.{table} of dist/default/openapi.json is stale: regenerate it \
             (dist/default `emit_openapi_artifact`, BUSBAR_EMIT_OPENAPI) and commit the result"
        );
    }

    // Every operation core declares is in the committed file (planes add theirs on top).
    let mut missing = Vec::new();
    for (path, item) in generated["paths"].as_object().expect("paths").iter() {
        for (method, _) in item.as_object().expect("a path item").iter() {
            if committed["paths"][path].get(method).is_none() {
                missing.push(format!("{} {path}", method.to_uppercase()));
            }
        }
    }
    assert!(
        missing.is_empty(),
        "operations the generator declares that dist/default/openapi.json lacks (stale): {missing:#?}"
    );
}
