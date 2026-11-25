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

/// busbar#481 (Aikido 937; 2A-sec ruling 25 Nov): `KEEP_ALL_EXCEPT_DENIED` keeps every response field but the
/// kernel's own, and core's credential fields are the kernel's own: `set-cookie`, `cookie`, `authorization` and
/// the proxy credential fields never cross to a plugin under it, whatever its deny list names (none here). An
/// ordinary field still crosses. No opt-in in 1.6.0.
#[test]
fn keep_all_except_denied_never_keeps_a_credential_field() {
    use crate::conn::codes::{keeps_response_field_of, KEEP_ALL_EXCEPT_DENIED};
    let none: [&str; 0] = [];
    for name in [
        "set-cookie",
        "cookie",
        "authorization",
        "proxy-authorization",
        "proxy-authenticate",
    ] {
        assert!(
            !keeps_response_field_of(
                KEEP_ALL_EXCEPT_DENIED,
                &none,
                &none,
                name,
                std::iter::empty()
            ),
            "`{name}` never crosses under KEEP_ALL_EXCEPT_DENIED"
        );
    }
    assert!(keeps_response_field_of(
        KEEP_ALL_EXCEPT_DENIED,
        &none,
        &none,
        "x-request-id",
        std::iter::empty()
    ));
}

/// G04 B1: the fields the distribution states are stated once per process, never as an empty list or a
/// name that is not a lowercase header field name, never replaced by another list; once stated, the keep
/// rule refuses each of them, in any case, whatever a keep list names. The only statement in this
/// process (one list per process), so its steps run in this one test.
#[test]
fn the_stated_client_credential_fields_are_stated_once_and_never_kept() {
    use crate::conn::codes::{
        is_stated_credential_field, keeps_response_field_of, state_credential_fields,
        stated_credential_fields, KEEP_ALL_EXCEPT_DENIED, KEEP_NAMED,
    };
    const STATED: [&str; 2] = ["x-g04-stated-a", "x-g04-stated-b"];
    let denied: [&str; 0] = [];
    assert!(state_credential_fields([]).is_err(), "never an empty list");
    assert!(state_credential_fields(["X-G04-Upper"]).is_err());
    assert!(state_credential_fields(["x-g04 space"]).is_err());
    assert!(
        stated_credential_fields().is_empty(),
        "a refused statement states nothing"
    );
    assert!(keeps_response_field_of(
        KEEP_NAMED,
        &STATED,
        &denied,
        STATED[0],
        std::iter::empty()
    ));
    state_credential_fields(STATED).expect("stated");
    state_credential_fields(STATED).expect("the same list again is a no-op");
    assert!(
        state_credential_fields(["x-g04-stated-a"]).is_err(),
        "never replaced by another list"
    );
    assert_eq!(
        stated_credential_fields()
            .iter()
            .map(|field| &**field)
            .collect::<Vec<_>>(),
        STATED
    );
    for name in STATED {
        assert!(is_stated_credential_field(name));
        assert!(is_stated_credential_field(&name.to_ascii_uppercase()));
        assert!(
            !keeps_response_field_of(KEEP_NAMED, &STATED, &denied, name, std::iter::empty()),
            "`{name}` is never kept"
        );
        assert!(
            !keeps_response_field_of(
                KEEP_ALL_EXCEPT_DENIED,
                &denied,
                &denied,
                name,
                std::iter::empty()
            ),
            "`{name}` never crosses under KEEP_ALL_EXCEPT_DENIED (busbar#481)"
        );
    }
    assert!(!is_stated_credential_field("x-g04-unstated"));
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
