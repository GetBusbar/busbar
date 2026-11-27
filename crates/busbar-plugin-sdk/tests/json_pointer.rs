// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

use busbar_plugin_sdk::json::{JsonValueTrait, json, pointer, pointer_mut};

#[test]
fn pointer_decodes_each_escape_once() {
    let mut value = json!({
        "": "empty",
        "items": [{"~1": "tilde-one", "/": "slash", "clé/~": "both"}]
    });

    assert_eq!(pointer(&value, ""), Some(&value));
    for (path, expected) in [
        ("/", "empty"),
        ("/items/0/~01", "tilde-one"),
        ("/items/0/~1", "slash"),
        ("/items/0/clé~1~0", "both"),
    ] {
        assert_eq!(pointer(&value, path).unwrap().as_str(), Some(expected));
    }

    *pointer_mut(&mut value, "/items/0/~01").unwrap() = json!("updated");
    assert_eq!(
        pointer(&value, "/items/0/~01").unwrap().as_str(),
        Some("updated")
    );
}

#[test]
fn malformed_pointer_cannot_address_a_literal_key() {
    let original = json!({"items": {"name~": "plain tilde", "name~2": "literal tilde-two"}});
    let mut value = original.clone();

    for path in ["/items/name~", "/items/name~2"] {
        assert!(pointer(&value, path).is_none(), "{path}");
        assert!(pointer_mut(&mut value, path).is_none(), "{path}");
    }
    assert_eq!(value, original);
    assert_eq!(
        pointer(&value, "/items/name~02").unwrap().as_str(),
        Some("literal tilde-two")
    );
}
