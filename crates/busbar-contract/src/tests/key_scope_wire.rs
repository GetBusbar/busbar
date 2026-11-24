// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! KEY SCOPE WIRE (GENERIC-MEMBERS section 5.3, SECURITY): a stored key row's grant field decodes to the same
//! grant whatever kind it names, and its meaning never moves: `[]` is scoped and grants nothing, an absent
//! grant is unscoped.
//!
//! The 1.5.5-shaped row (`"allowed_pools":...`, one dedicated field) still decodes to exactly the grant it
//! held: that field is the stored-record convention's `allowed_{kind}s` for its kind, read with no plane
//! loaded and no literal of core's. 1.6.0 re-encodes every kind alike (`allowed_{kind}s`, plus the `scoped`
//! marker on a scoped key, so the empty list can never widen to "all"): the re-encoded row is asserted
//! byte for byte, and it decodes back to the same grant.

use crate::records::VirtualKey;

/// A stored key row as the store holds it, with `scope` (whole grant members, or nothing) in its place.
fn row(scope: &str) -> String {
    format!(
        r#"{{"id":"vk_1","generation_hash":"binding:vk_1:1","name":"n",{scope}"enabled":true,"created_at":1,"group":null,"labels":{{}},"expires_at":null,"deleted_at":null,"revision":0}}"#
    )
}

/// The key's grant as `(kind, value)` pairs; `None` = unscoped.
fn grant(key: &VirtualKey) -> Option<Vec<(String, String)>> {
    key.allowed_scopes.as_ref().map(|list| {
        list.iter()
            .map(|s| (s.kind.clone(), s.value.clone()))
            .collect()
    })
}

fn decoded(stored: &str) -> VirtualKey {
    crate::json::parse_str(stored)
        .unwrap_or_else(|e| panic!("the stored row decodes: {e}: {stored}"))
}

fn pairs(list: &[(&str, &str)]) -> Vec<(String, String)> {
    list.iter()
        .map(|(kind, value)| ((*kind).to_owned(), (*value).to_owned()))
        .collect()
}

#[test]
fn key_scope_wire() {
    // (the 1.5.5-shaped member, the 1.6.0 encoding of the same grant)
    for (old, new) in [
        (
            r#""allowed_pools":["a"],"#,
            r#""scoped":true,"allowed_pools":["a"],"#,
        ),
        (
            r#""allowed_pools":["*"],"#,
            r#""scoped":true,"allowed_pools":["*"],"#,
        ),
        (r#""allowed_pools":[],"#, r#""scoped":true,"#),
        (r#""allowed_pools":null,"#, ""),
        ("", ""),
    ] {
        let stored = decoded(&row(old));
        let again = crate::json::to_string(&stored).expect("the key re-encodes");
        assert_eq!(again, row(new), "the uniform encoding of {old}");
        let back = decoded(&again);
        assert_eq!(grant(&back), grant(&stored), "{old}: the grant never moves");
        assert_eq!(
            crate::json::to_string(&back).expect("the key re-encodes"),
            again,
            "the uniform encoding is stable"
        );
    }

    let one = decoded(&row(r#""allowed_pools":["a"],"#));
    assert_eq!(grant(&one), Some(pairs(&[("pool", "a")])));
    assert!(one.scope_allowed("pool", "a"));
    assert!(!one.scope_allowed("pool", "b"));

    let wildcard = decoded(&row(r#""allowed_pools":["*"],"#));
    assert_eq!(
        grant(&wildcard),
        Some(pairs(&[("pool", "*")])),
        "the wildcard is stored and read back as the literal grant `*`"
    );

    for empty in [r#""allowed_pools":[],"#, r#""scoped":true,"#] {
        let empty = decoded(&row(empty));
        assert_eq!(
            grant(&empty),
            Some(Vec::new()),
            "`[]` stays scoped: the empty set, never all"
        );
        assert!(!empty.scope_allowed("pool", "a"), "`[]` grants nothing");
        assert!(!empty.scope_allowed("pool", "*"), "`[]` grants nothing");
    }

    let null = decoded(&row(r#""allowed_pools":null,"#));
    assert_eq!(grant(&null), None, "an absent grant is unscoped");
    assert!(null.scope_allowed("pool", "a"));

    // A row written without the member at all reads as the absent grant, and re-encodes as no member.
    let missing = decoded(&row(""));
    assert_eq!(grant(&missing), None, "a missing grant is unscoped");
    assert!(missing.scope_allowed("pool", "a"));

    // Every kind is read the same way: a declared kind's `[]` is deny-all, its absence unscoped.
    let convoy = decoded(&row(r#""allowed_convoys":[],"#));
    assert_eq!(grant(&convoy), Some(Vec::new()));
    assert!(!convoy.scope_allowed("convoy", "north"));
    let convoy = decoded(&row(r#""allowed_convoys":["north"],"#));
    assert_eq!(grant(&convoy), Some(pairs(&[("convoy", "north")])));
    assert!(
        !convoy.scope_allowed("pool", "north"),
        "another kind is another item"
    );
}
