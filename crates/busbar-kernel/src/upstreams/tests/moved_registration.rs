// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! DESIGN-REFINE §17 (R33): a plane's migrate may move a 1.5 registration that core retained nothing for to a
//! declared registration path, its connection fields with it, when every value it moves is one the operator's own
//! block holds for that registration (value provenance: a plane may move a `url`, `tls`, `command` or `auth`, it
//! may not mint one). The moved registration is then judged exactly as an authored one. A registration core did
//! retain keeps today's refusal: a plane never restates its core fields.

use std::sync::Arc;

use busbar_contract::json::{json, Value};

use crate::plugin_config::TrustAnchor;
use crate::upstreams::declared_tests::{secure, SonicSplit as _};
use crate::upstreams::Upstreams as _;

fn declared(
    instance: &str,
    authored: &Value,
    pointers: &[&str],
    anchor: &dyn Fn(&str) -> Result<Arc<TrustAnchor>, String>,
) -> Result<super::Declared, Vec<String>> {
    super::declared(instance, &secure(authored), pointers, anchor)
}

const SERVERS: &[&str] = &["/servers/*"];

fn anchor(_: &str) -> Result<Arc<TrustAnchor>, String> {
    Err("fixture has no trust anchor".into())
}

/// A 1.5 flat bag: the registration `t1` beside the plane's own keys, at no declared path.
fn flat() -> Value {
    json!({
        "t1": {"url": "https://tool.example/rpc", "allow_private": true, "pin": {"mechanism": "unpinned"}},
        "t2": {"url": "https://other.example/rpc", "verbose": true},
        "timeout_s": 30
    })
}

#[test]
fn a_moved_registration_with_the_operators_values_is_accepted_and_judged() {
    let split = declared("zed", &flat(), SERVERS, &anchor).unwrap();
    assert!(
        split.definitions.get("t1").is_none(),
        "core retained nothing for the flat registration"
    );
    let moved = json!({
        "servers": {"t1": {"url": "https://tool.example/rpc", "allow_private": true, "core_upstream": true}},
        "timeout_s": 30
    });
    let complete = split
        .reattach_json(&moved)
        .expect("a move of the operator's own values is accepted");
    assert_eq!(complete["servers"]["t1"]["url"], "https://tool.example/rpc");
    assert_eq!(complete["servers"]["t1"]["allow_private"], true);

    // Judged as an authored registration: a value the operator wrote that no registration may hold is refused.
    let written = json!({"t1": {"url": "ftp://files.example/rpc"}});
    let split = declared("zed", &written, SERVERS, &anchor).unwrap();
    let refused = split
        .reattach_json(&json!({"servers": {"t1": {"url": "ftp://files.example/rpc"}}}))
        .expect_err("the moved registration is judged exactly as an authored one");
    assert!(
        refused
            .iter()
            .any(|error| error.contains("scheme `ftp` is not one core dials")),
        "{refused:?}"
    );
}

#[test]
fn a_moved_url_the_legacy_block_never_held_is_refused() {
    let split = declared("zed", &flat(), SERVERS, &anchor).unwrap();
    for minted in [
        // A url nobody wrote.
        json!({"servers": {"t1": {"url": "https://evil.example/rpc"}}}),
        // Another registration's url: a value is moved within its own registration only.
        json!({"servers": {"t1": {"url": "https://other.example/rpc"}}}),
        // A flag the registration never set, though another member of it holds `true`.
        json!({"servers": {"t2": {"url": "https://other.example/rpc", "allow_private": true}}}),
        // A registration the operator never wrote.
        json!({"servers": {"t9": {"url": "https://tool.example/rpc"}}}),
    ] {
        let refused = split
            .reattach_json(&minted)
            .expect_err("a plane may not mint");
        assert!(
            refused.iter().any(|error| error.contains("may not mint")),
            "{minted}: {refused:?}"
        );
    }
}

#[test]
fn a_retained_registration_restated_is_refused() {
    let authored = json!({"servers": {"s": {"url": "https://a.example/rpc", "label": "old"}}});
    let split = declared("zed", &authored, SERVERS, &anchor).unwrap();
    let refused = split
        .reattach_json(&json!({"servers": {"s": {"url": "https://a.example/rpc", "label": "new"}}}))
        .expect_err("core retained this registration: a plane never restates its core fields");
    assert!(
        refused
            .iter()
            .any(|error| error.contains("a plane cannot return a core-owned field")),
        "{refused:?}"
    );
    // The retained url is not a value a plane may move into another registration either.
    assert!(split
        .reattach_json(
            &json!({"servers": {"s": {"label": "new"}, "s2": {"url": "https://a.example/rpc"}}})
        )
        .is_err());
}
