// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! KEY SCOPE WIRE (GENERIC-MEMBERS section 5.3, SECURITY): a stored key row's `allowed_pools` decodes and
//! re-encodes byte for byte, and its meaning never moves: `[]` is scoped and grants nothing, an absent grant is
//! unscoped.
//!
//! GREEN TODAY AND MUST STAY GREEN. It guards the later change that reads `allowed_pools` as one generated
//! `allowed_<kind>s` field with no core literal: a stored row from 1.5.5 must keep decoding to the same grant,
//! and the empty list must never widen to "all".

use crate::records::VirtualKey;

/// A stored key row as the store holds it, with `scope` (a whole `"allowed_pools":...,` member, or nothing)
/// in its place.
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
    for scope in [
        r#""allowed_pools":["a"],"#,
        r#""allowed_pools":["*"],"#,
        r#""allowed_pools":[],"#,
        r#""allowed_pools":null,"#,
    ] {
        let stored = row(scope);
        let again = crate::json::to_string(&decoded(&stored)).expect("the key re-encodes");
        assert_eq!(again, stored, "a stored row re-encodes byte for byte");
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

    let empty = decoded(&row(r#""allowed_pools":[],"#));
    assert_eq!(
        grant(&empty),
        Some(Vec::new()),
        "`[]` stays scoped: the empty set, never all"
    );
    assert!(!empty.scope_allowed("pool", "a"), "`[]` grants nothing");
    assert!(!empty.scope_allowed("pool", "*"), "`[]` grants nothing");

    let null = decoded(&row(r#""allowed_pools":null,"#));
    assert_eq!(grant(&null), None, "an absent grant is unscoped");
    assert!(null.scope_allowed("pool", "a"));

    // A row written without the member at all reads as the absent grant, and re-encodes as the stored `null`.
    let missing = decoded(&row(""));
    assert_eq!(grant(&missing), None, "a missing grant is unscoped");
    assert!(missing.scope_allowed("pool", "a"));
    assert_eq!(
        crate::json::to_string(&missing).expect("the key re-encodes"),
        row(r#""allowed_pools":null,"#)
    );
}
