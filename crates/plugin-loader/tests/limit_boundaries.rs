// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings-schema validator's published nesting bounds, at their boundaries.

use busbar_plugin_loader::settings_schema::validate_secret_fields;

/// Validate the schema `text`; it is read as the validator's own document type.
fn validate(text: &str) -> Result<(), String> {
    validate_secret_fields(&text.parse().expect("the schema is JSON"))
}

/// A schema whose root `$ref` leads through `links` definitions to a plain object: the chain is resolved
/// `links` levels deep.
fn ref_chain(links: usize) -> String {
    let defs: Vec<String> = (0..links)
        .map(|index| {
            if index + 1 == links {
                format!(r#""d{index}":{{"type":"object"}}"#)
            } else {
                format!(r##""d{index}":{{"$ref":"#/$defs/d{}"}}"##, index + 1)
            }
        })
        .collect();
    format!(
        r##"{{"$ref":"#/$defs/d0","$defs":{{{}}}}}"##,
        defs.join(",")
    )
}

/// A schema whose `properties` nest `levels` object schemas below the root, built as the validator's own
/// document type rather than parsed: each level opens two JSON objects (the schema and its `properties`),
/// so the text of 64 levels nests 129 deep and the JSON reader's own 128-level recursion limit would refuse
/// it before the validator's bound is ever reached.
fn property_chain<V>(levels: usize) -> V
where
    V: From<&'static str> + FromIterator<(&'static str, V)>,
{
    let object = || ("type", V::from("object"));
    let mut schema: V = [object()].into_iter().collect();
    for _ in 0..levels {
        let properties: V = [("n", schema)].into_iter().collect();
        schema = [object(), ("properties", properties)].into_iter().collect();
    }
    schema
}

/// LIM-MAX_RESOLVE_DEPTH: a `$ref` chain resolved 64 levels deep is admitted, 65 is refused as nesting too
/// deep while resolving.
#[test]
fn max_resolve_depth_admits_n_and_refuses_n_plus_one() {
    assert_eq!(validate(&ref_chain(64)), Ok(()));
    let refused = validate(&ref_chain(65)).unwrap_err();
    assert!(
        refused.contains("nests deeper than 64 levels while resolving"),
        "{refused}"
    );
}

/// LIM-MAX_SCAN_DEPTH: a schema nested 64 `properties` levels deep is admitted, 65 is refused as nesting too
/// deep.
#[test]
fn max_scan_depth_admits_n_and_refuses_n_plus_one() {
    assert_eq!(validate_secret_fields(&property_chain(64)), Ok(()));
    let refused = validate_secret_fields(&property_chain(65)).unwrap_err();
    assert!(refused.contains("nests deeper than 64 levels"), "{refused}");
}
