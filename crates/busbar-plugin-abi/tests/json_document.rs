// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DESIGN-REFINE R7: `json::is_document`, the strict check a plugin runs on a JSON document.
#![cfg(feature = "json")]

use busbar_plugin_abi::json::is_document;

#[test]
fn one_well_formed_document_is_accepted() {
    for ok in [
        &b"{}"[..],
        b"[]",
        b"1",
        b"\"x\"",
        b"null",
        br#"{"a":[1,{"b":true}],"c":{"a":1}}"#,
    ] {
        assert!(is_document(ok), "{}", String::from_utf8_lossy(ok));
    }
}

#[test]
fn trailing_bytes_duplicate_keys_and_depth_are_refused() {
    assert!(!is_document(b"{} {}"), "trailing bytes");
    assert!(!is_document(b"{}x"), "trailing bytes");
    assert!(!is_document(br#"{"a":1,"a":2}"#), "duplicate key");
    assert!(
        !is_document(br#"{"x":{"a":1,"a":2}}"#),
        "nested duplicate key"
    );
    assert!(
        !is_document(br#"[{"a":1,"a":2}]"#),
        "duplicate key in an array element"
    );
    assert!(!is_document(b""), "empty");
    assert!(!is_document(b"{\"a\":\xff}"), "invalid UTF-8");
    let deep = "[".repeat(10_000) + &"]".repeat(10_000);
    assert!(!is_document(deep.as_bytes()), "beyond core's depth bound");
}
