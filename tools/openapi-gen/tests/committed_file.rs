// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The generator against the committed `dist/default/openapi.json` (the document the product serves),
//! on every MR pipeline: `busbar_openapi_gen::committed`. The comparison with the distribution's planes
//! seated is dist/default's `served_openapi_equals_committed_file`, at the release candidate.

use std::path::PathBuf;

use busbar_openapi_gen::committed;

/// The committed document.
fn path() -> PathBuf {
    // The issuer grammar is its owner's, as the composition root installs it, once per process.
    static ISSUER: std::sync::Once = std::sync::Once::new();
    ISSUER.call_once(busbar_core_oauth2::install::<busbar_core_oauth2::NoConnections>);
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../dist/default/openapi.json")
}

#[test]
fn openapi_json_matches_committed_file() {
    committed::check_file(&path()).unwrap_or_else(|stale| panic!("{stale}"));
}

/// The MR check accepts the committed document and refuses any other: a stale or hand-edited member
/// of any part core generates (an operation, a component schema, a configuration form), added,
/// changed or removed.
#[test]
fn a_stale_or_hand_edited_document_is_refused() {
    use serde_json::{json, Value};

    let text = std::fs::read(path()).expect("read the committed document");
    committed::check(&text).expect("the committed document is the generator's");

    let current: Value = serde_json::from_slice(&text).expect("the committed document parses");
    // (what is wrong, the object it is wrong in, the member, its wrong value: none = removed).
    let wrong = [
        (
            "a component member of another type",
            "/components/schemas/GroupView/properties/enabled",
            "type",
            Some(json!("string")),
        ),
        (
            "a component member missing",
            "/components/schemas/LimitView/properties",
            "per",
            None,
        ),
        (
            "a component nothing generates",
            "/components/schemas",
            "HandWritten",
            Some(json!({"type": "object"})),
        ),
        (
            "an operation's parameters missing",
            "/paths/~1api~1v1~1admin~1usage/get",
            "parameters",
            None,
        ),
        (
            "an operation's answer of another schema",
            "/paths/~1api~1v1~1admin~1groups/get/responses/200",
            "content",
            Some(json!({})),
        ),
        (
            "an operation nothing generates",
            "/paths",
            "/api/v1/admin/hand-written",
            Some(json!({"get": {}})),
        ),
        (
            "a configuration form with another default",
            "/x-busbar-config-schemas/schema/$defs/Group/properties/enabled",
            "default",
            Some(json!(false)),
        ),
        (
            "a form of the member-set tables missing a member",
            "/x-busbar-config-schemas/schema/$defs/PoolFailover/properties",
            "max_hops",
            None,
        ),
        (
            "the issuer form of another type",
            "/x-busbar-config-schemas/schema/$defs/IssuerInput",
            "type",
            Some(json!("string")),
        ),
        (
            "a description edited by hand",
            "/components/schemas/GroupView",
            "description",
            Some(json!("Edited by hand.")),
        ),
    ];
    let mut accepted = Vec::new();
    for (what, at, member, value) in wrong {
        let mut document = current.clone();
        let object = document
            .pointer_mut(at)
            .and_then(Value::as_object_mut)
            .unwrap_or_else(|| panic!("the committed document has an object at {at}"));
        let before = match value {
            Some(value) => object.insert(member.to_owned(), value),
            None => object.remove(member),
        };
        assert_ne!(
            before.as_ref(),
            object.get(member),
            "{what}: the edit at {at} changes the document"
        );
        if committed::check(document.to_string().as_bytes()).is_ok() {
            accepted.push(what);
        }
    }
    assert_eq!(accepted, Vec::<&str>::new(), "the MR check accepted these");
}
