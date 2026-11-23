// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! PLUG-NEEDS-2 r24: the auth facts core's configuration binds to a plane's routes, as core writes
//! them at the plane's D_ROUTE_AUTH_PATH, so a plane states how a caller authenticates from core's
//! configuration and never from auth logic of its own.

use super::*;
use crate::auth::route_chain::ConfiguredAuth;
use crate::config::min3::RouteAuthInstances;
use crate::issued::KeyCarriers;
use busbar_contract::json;
use busbar_ports::auth::{CarrierPlace, DeclaredCarrier};

fn route(id: u32) -> PlaneRoute<'static> {
    PlaneRoute {
        id,
        admin: false,
        signed: false,
        cred_header: None,
    }
}

fn bearer() -> DeclaredCarrier {
    DeclaredCarrier {
        place: CarrierPlace::Header,
        field: "authorization".into(),
        scheme: Some("Bearer".into()),
        proof: false,
    }
}

fn proof() -> DeclaredCarrier {
    DeclaredCarrier {
        place: CarrierPlace::Header,
        field: "dpop".into(),
        scheme: None,
        proof: true,
    }
}

const CHALLENGE: &str =
    "Bearer resource_metadata=\"{public_url}/.well-known/oauth-protected-resource{mount}\"";

#[test]
fn each_route_states_its_bound_members_carriers_and_challenge() {
    let oidc_headers: Box<[Box<str>]> = Box::new([]);
    let hooks_headers: Box<[Box<str>]> = Box::new(["x-signature".into()]);
    let configured = [
        ConfiguredAuth {
            name: "oidc",
            cred_headers: &oidc_headers,
        },
        ConfiguredAuth {
            name: "hooks",
            cred_headers: &hooks_headers,
        },
    ];
    let members = [
        MemberFacts {
            name: "oidc",
            carriers: vec![bearer(), proof()],
            challenge: Some(CHALLENGE),
        },
        MemberFacts {
            name: "hooks",
            carriers: with_cred_headers(Vec::new(), &hooks_headers),
            challenge: None,
        },
        keys_member(
            "keys",
            &KeyCarriers::configured(&["authorization", "x-api-key"]).expect("carriers"),
        ),
    ];
    let mut explicit = RouteAuthInstances::new();
    explicit.insert((Box::from("agents"), 2), vec![Box::from("hooks")]);
    let routes = [
        // 1: the data chain.
        route(1),
        // 2: the operator's own binding wins over the data chain.
        route(2),
        // 3: an admin verb, judged by the admin chain: no facts.
        PlaneRoute {
            admin: true,
            ..route(3)
        },
        // 4: a signed route nobody bound is not served: no facts.
        PlaneRoute {
            signed: true,
            ..route(4)
        },
        // 5: a credential header no configured instance reads chooses nothing (E01): the data chain.
        PlaneRoute {
            cred_header: Some("x-unread"),
            ..route(5)
        },
        // 6: nor does a header an instance reads: unbound, the data chain.
        PlaneRoute {
            cred_header: Some("x-signature"),
            ..route(6)
        },
    ];
    let facts = route_auth_facts(
        "agents",
        &routes,
        &explicit,
        &configured,
        &["oidc", "keys", "anonymous"],
        &members,
    )
    .expect("every chain member states its facts");
    let oidc = format!(
        "{{\"instance\":\"oidc\",\"carriers\":[{{\"place\":\"header\",\"field\":\"authorization\",\
         \"scheme\":\"Bearer\"}},{{\"place\":\"header\",\"field\":\"dpop\",\"proof\":true}}],\
         \"challenge\":{}}}",
        json::to_string(CHALLENGE).expect("text")
    );
    let keys =
        "{\"instance\":\"keys\",\"carriers\":[{\"place\":\"header\",\"field\":\"authorization\",\
                \"scheme\":\"Bearer\"},{\"place\":\"header\",\"field\":\"x-api-key\"}]}";
    let anonymous = "{\"instance\":\"anonymous\",\"carriers\":[]}";
    let hooks =
        "{\"instance\":\"hooks\",\"carriers\":[{\"place\":\"header\",\"field\":\"x-signature\"}]}";
    // Compared as JSON values: the members of an object are unordered (RFC 8259 §4).
    let data = format!("[{oidc},{keys},{anonymous}]");
    let expected = format!("{{\"1\":{data},\"2\":[{hooks}],\"5\":{data},\"6\":{data}}}");
    assert_eq!(
        facts,
        json::parse_value(expected.as_bytes()).expect("expected facts")
    );
}

#[test]
fn a_member_with_no_stated_facts_writes_nothing() {
    let refused = route_auth_facts(
        "agents",
        &[route(1)],
        &RouteAuthInstances::new(),
        &[],
        &["oidc"],
        &[],
    );
    assert!(
        refused.is_err_and(|why| why.contains("'oidc'")),
        "a chain member whose facts core does not hold is never written as reading nothing"
    );
}

#[test]
fn no_chain_writes_an_empty_object() {
    let facts = route_auth_facts(
        "agents",
        &[route(1)],
        &RouteAuthInstances::new(),
        &[],
        &[],
        &[],
    )
    .expect("an empty data chain binds nothing");
    assert_eq!(json::to_string(&facts).expect("text"), "{}");
}
