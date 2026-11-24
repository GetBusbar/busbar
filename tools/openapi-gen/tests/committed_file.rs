// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The generator against the committed `dist/default/openapi.json` (the document the product serves).
//! The generator is `busbar_openapi_gen::openapi_doc()`; this process seats no plane, so only what
//! planes do not shape is compared here: the operations core itself declares and the closed tables
//! (reasons, plugin refusals, unit reasons, audit actions). The byte-for-byte comparison with the
//! distribution's planes seated is dist/default's `served_openapi_equals_committed_file`.

fn committed() -> serde_json::Value {
    let path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../dist/default/openapi.json");
    let text = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("read the committed document {}: {e}", path.display()));
    serde_json::from_str(&text).expect("the committed document parses")
}

#[test]
fn openapi_json_matches_committed_file() {
    let generated = busbar_openapi_gen::openapi_doc();
    let committed = committed();

    assert_eq!(generated["openapi"], committed["openapi"]);
    assert_eq!(generated["info"]["version"], committed["info"]["version"]);

    // The closed tables are core's alone: a code that adds a reason, a refusal or an audit action
    // without regenerating the committed file fails here, not at the next release.
    for table in [
        "x-busbar-reasons",
        "x-busbar-plugin-refusals",
        "x-busbar-unit-reasons",
        "x-busbar-audit-actions",
    ] {
        assert_eq!(
            generated["components"][table], committed["components"][table],
            "components.{table} of dist/default/openapi.json is stale: regenerate it \
             (dist/default `emit_openapi_artifact`, BUSBAR_EMIT_OPENAPI) and commit the result"
        );
    }

    // Every operation core declares is in the committed file (planes add theirs on top).
    let mut missing = Vec::new();
    for (path, item) in generated["paths"].as_object().expect("paths") {
        for method in item.as_object().expect("a path item").keys() {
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
