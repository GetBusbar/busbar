// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUG-NEEDS-2 r24: core writes its route auth facts at the plane's D_ROUTE_AUTH_PATH (§12.7 core
//! values), and only there; the operator may not write that position.

use super::*;

fn plane(path: Option<&str>) -> Described {
    Described {
        kind: KindCode::Plane,
        methods: 0,
        facts: 0,
        items: path
            .map(|path| {
                (
                    busbar_plugin_sdk::plane::tag::D_ROUTE_AUTH_PATH,
                    path.as_bytes().to_vec(),
                )
            })
            .into_iter()
            .collect(),
        schema: None,
        metrics: Vec::new(),
        endpoint_paths: Box::default(),
    }
}

fn facts() -> json::Value {
    json::parse_value(
        br#"{"1":[{"instance":"keys","carriers":[{"place":"header","field":"authorization","scheme":"Bearer"}]}]}"#,
    )
    .expect("facts")
}

#[test]
fn core_writes_route_auth_facts_at_the_declared_position() {
    let facts = facts();
    let mut bag = SecureJson::parse(br#"{"agents":{}}"#).expect("bag");
    plane(Some("/route_auth"))
        .write_core_values(&mut bag, None, &[], &[], Some(&facts), "agents")
        .expect("core writes its facts");
    assert!(bag
        .pointer("/route_auth")
        .is_some_and(|held| held.same_value(&facts)));
}

#[test]
fn a_plane_that_declares_no_position_gets_no_facts() {
    let mut bag = SecureJson::parse(br#"{"agents":{}}"#).expect("bag");
    let untouched = bag.clone();
    plane(None)
        .write_core_values(&mut bag, None, &[], &[], Some(&facts()), "agents")
        .expect("nothing to write");
    assert!(bag.view().same(untouched.view()));
}

#[test]
fn the_operator_may_not_write_the_route_auth_position() {
    let mut bag =
        SecureJson::parse(br#"{"route_auth":{"1":[{"instance":"forged","carriers":[]}]}}"#)
            .expect("bag");
    assert!(
        plane(Some("/route_auth"))
            .write_core_values(&mut bag, None, &[], &[], Some(&facts()), "agents")
            .is_err(),
        "an operator-written route auth position never reaches the plane as core's facts"
    );
}
