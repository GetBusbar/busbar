// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The settings-schema validator's published nesting bounds, at their boundaries.

use busbar_plugin_loader::settings_schema::validate_secret_fields;
use serde_json::{json, Value};

/// A schema whose root `$ref` leads through `links` definitions to a plain object: the chain is resolved
/// `links` levels deep.
fn ref_chain(links: usize) -> Value {
    let mut defs = serde_json::Map::new();
    for index in 0..links {
        let schema = if index + 1 == links {
            json!({"type": "object"})
        } else {
            json!({"$ref": format!("#/$defs/d{}", index + 1)})
        };
        defs.insert(format!("d{index}"), schema);
    }
    json!({"$ref": "#/$defs/d0", "$defs": defs})
}

/// A schema whose `properties` nest `levels` object schemas below the root.
fn property_chain(levels: usize) -> Value {
    let mut schema = json!({"type": "object"});
    for _ in 0..levels {
        schema = json!({"type": "object", "properties": {"n": schema}});
    }
    schema
}

/// LIM-MAX_RESOLVE_DEPTH: a `$ref` chain resolved 64 levels deep is admitted, 65 is refused as nesting too
/// deep while resolving.
#[test]
fn max_resolve_depth_admits_n_and_refuses_n_plus_one() {
    assert_eq!(validate_secret_fields(&ref_chain(64)), Ok(()));
    let refused = validate_secret_fields(&ref_chain(65)).unwrap_err();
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
