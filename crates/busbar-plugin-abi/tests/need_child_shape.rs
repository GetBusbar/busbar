// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DESIGN-REFINE section 23: the CHILD Need's shape. `flags` = the op only; `a`, `b`, `secret`, `trust` = 0;
//! arg0 = the payload, args 1..=3 empty. The plugin names no plane, route, member, credential or URL: any other
//! field set is INVALID before a handler runs. Only a hook chain may ask it. The decode table is core's side
//! (`host` feature), as `json_document.rs` is the `json` feature's.
#![cfg(feature = "host")]

use busbar_plugin_abi::host_side::driver::{Need, NeedRow, decode_need};
use busbar_plugin_abi::host_side::needs::NeedErr;
use busbar_plugin_abi::need::op;
use busbar_plugin_abi::types::KindCode;

fn need(flags: u32, a: u64, b: u64, secret: u32, trust: u32, args: [&[u8]; 4]) -> Vec<u8> {
    let mut bytes = Vec::new();
    bytes.extend_from_slice(&op::CHILD.to_ne_bytes());
    bytes.extend_from_slice(&flags.to_ne_bytes());
    bytes.extend_from_slice(&a.to_ne_bytes());
    bytes.extend_from_slice(&b.to_ne_bytes());
    bytes.extend_from_slice(&secret.to_ne_bytes());
    bytes.extend_from_slice(&trust.to_ne_bytes());
    for arg in args {
        bytes.extend_from_slice(&u32::try_from(arg.len()).expect("small").to_ne_bytes());
    }
    for arg in args {
        bytes.extend_from_slice(arg);
    }
    bytes
}

const E: &[u8] = &[];
const PAYLOAD: &[u8] = b"{\"prompt\":\"classify me\"}";

#[test]
fn need_child_with_only_a_payload_decodes_to_that_payload() {
    let body = need(0, 0, 0, 0, 0, [PAYLOAD, E, E, E]);
    match decode_need(&body) {
        Ok(Need::Child { payload }) => assert_eq!(payload, PAYLOAD),
        Ok(_) => panic!("CHILD decoded as another Need"),
        Err(err) => panic!("a well-formed CHILD is refused: {err:?}"),
    }
    let empty = need(0, 0, 0, 0, 0, [E, E, E, E]);
    assert!(
        matches!(decode_need(&empty), Ok(Need::Child { payload }) if payload.is_empty()),
        "an empty payload is the plugin's to send; core bounds it by the grant"
    );
}

#[test]
fn need_child_with_any_other_field_set_is_invalid() {
    let cases: [(&str, Vec<u8>); 9] = [
        ("a", need(0, 1, 0, 0, 0, [PAYLOAD, E, E, E])),
        ("b", need(0, 0, 1, 0, 0, [PAYLOAD, E, E, E])),
        ("secret", need(0, 0, 0, 1, 0, [PAYLOAD, E, E, E])),
        ("trust", need(0, 0, 0, 0, 1, [PAYLOAD, E, E, E])),
        ("flags", need(1, 0, 0, 0, 0, [PAYLOAD, E, E, E])),
        (
            "egress flags",
            need(1 << 16, 0, 0, 0, 0, [PAYLOAD, E, E, E]),
        ),
        ("arg1", need(0, 0, 0, 0, 0, [PAYLOAD, b"decisions", E, E])),
        ("arg2", need(0, 0, 0, 0, 0, [PAYLOAD, E, b"route", E])),
        (
            "arg3",
            need(0, 0, 0, 0, 0, [PAYLOAD, E, E, b"https://x.test/"]),
        ),
    ];
    for (field, body) in cases {
        assert_eq!(
            decode_need(&body).err(),
            Some(NeedErr::Invalid),
            "a CHILD with {field} set is INVALID"
        );
    }
}

#[test]
fn need_child_is_in_the_hook_row_only() {
    use KindCode::{Auth, Export, Hook, Plane, Secret, Store, Transport};
    assert!(NeedRow::of(Hook, false).allows(op::CHILD));
    for (kind, open) in [
        (Store, false),
        (Secret, false),
        (Auth, false),
        (Export, false),
        (Plane, false),
        (Transport, false),
        (Transport, true),
    ] {
        assert!(
            !NeedRow::of(kind, open).allows(op::CHILD),
            "{kind:?} may not ask CHILD"
        );
    }
    assert!(!NeedRow::of(Auth, false).with_directory().allows(op::CHILD));
    assert!(!NeedRow::EMPTY.allows(op::CHILD));
}
