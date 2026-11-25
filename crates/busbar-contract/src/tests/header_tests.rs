// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for `crates/busbar-contract/src/header.rs`.

use super::*;

#[test]
fn a_named_response_field_remains_local_if_the_connection_nominates_it() {
    use crate::conn::codes::{keeps_response_field_of, KEEP_NAMED};
    let kept = ["x-trace", "x-result"];
    let denied: [&str; 0] = [];
    let connection = [b"keep-alive, X-Trace".as_slice()];
    assert!(!keeps_response_field_of(
        KEEP_NAMED, &kept, &denied, "x-trace", connection
    ));
    assert!(keeps_response_field_of(
        KEEP_NAMED, &kept, &denied, "x-result", connection
    ));
}

/// G04: the keep rule's own list names no vendor credential field: those are the distribution's packaging
/// data, stated once per process by the composition root (designer 2A-sec-A 16:22 B1), never a literal here.
#[test]
fn the_keep_rules_own_list_names_no_vendor_credential_field() {
    use crate::conn::codes::NEVER_KEPT;
    for name in [
        "x-api-key",
        "api-key",
        "x-goog-api-key",
        "x-amz-security-token",
    ] {
        assert!(
            !NEVER_KEPT.contains(&name),
            "`{name}` is no literal of core's"
        );
    }
    for name in [
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
    ] {
        assert!(NEVER_KEPT.contains(&name), "`{name}` is core's own");
    }
}

#[test]
fn header_value_rule_rejects_control_bytes_but_a_tab() {
    assert!(is_legal_header_value("normal value"));
    assert!(is_legal_header_value("has\ta\ttab"));
    assert!(!is_legal_header_value("has\ra\rcr"));
    assert!(!is_legal_header_value("has\na\nlf"));
    assert!(!is_legal_header_value("has\0a\0nul"));
    assert!(!is_legal_header_value("has\x7Fa\x7Fdel"));
    for c in ['\x01', '\x0b', '\x1b', '\x1f'] {
        assert!(!is_legal_header_value(&format!("a{c}b")), "{c:?}");
    }
}

#[test]
fn a_header_name_is_an_rfc_9110_token() {
    assert!(is_header_name_token(b"authorization"));
    assert!(is_header_name_token(b"X-Api_Key.1~!#$%&'*+^`|"));
    for bad in [
        &b""[..],
        b"authorization:x",
        b"a b",
        b"a\tb",
        b"a\r\nb",
        b"a(b",
        b"a/b",
        b"a\"b",
        b"\xc3\xa9",
    ] {
        assert!(!is_header_name_token(bad), "{bad:?}");
    }
}
