// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! Tests for `crates/busbar-contract/src/header.rs`.

use super::*;

#[test]
fn a_named_response_field_remains_local_if_the_connection_nominates_it() {
    use crate::abi::host::conn::connector::{keeps_response_field_of, KEEP_NAMED};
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
fn token_value_joins_the_scheme_word_and_the_credential() {
    assert_eq!(token_value("abc123"), "Bearer abc123");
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
