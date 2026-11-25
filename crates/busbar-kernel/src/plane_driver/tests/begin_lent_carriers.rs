// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CARRIERS-LENT: the head a DATA plane is lent, by the one rule `Task::begin` checks it against
//! (`HttpIn::each_header`). On a keys route whose chain read only `authorization`, a client
//! credential in a credential carrier is still never lent: the
//! route's withheld list is not the whole rule, core's client credential fields are withheld
//! whatever the chain read. `Task::begin` rebuilds the head it expects through this same rule, so a
//! request whose key rides a credential carrier is driven, never refused because the two disagree.

use crate::plane_driver::port::{HttpHead, HttpIn};
use std::sync::Arc;

/// The fields a caller's SDK sends, each credential carrier beside the request's own fields. The carriers beyond
/// core's own are the distribution's, stated as the root states them at assembly.
fn head() -> Vec<(String, Vec<u8>)> {
    crate::plane_driver::port::distribution_credentials::stated();
    vec![
        ("content-type".to_owned(), b"application/json".to_vec()),
        ("x-api-key".to_owned(), b"bbk_caller-key".to_vec()),
        ("x-example-version".to_owned(), b"2023-06-01".to_vec()),
        ("Cookie".to_owned(), b"session=caller-secret".to_vec()),
        ("api-key".to_owned(), b"caller-alpha-key".to_vec()),
        ("X-Goog-Api-Key".to_owned(), b"caller-beta-key".to_vec()),
        ("accept".to_owned(), b"application/json".to_vec()),
    ]
}

/// What a plane is lent of `fields` on a route whose withheld list is `withheld`.
fn lent(fields: Vec<(String, Vec<u8>)>, withheld: &[&str]) -> Vec<(String, Vec<u8>)> {
    let mut http = HttpIn::new(
        HttpHead::Text {
            method: "POST".into(),
            path: "/v1/messages".into(),
            query: String::new(),
            headers: fields,
        },
        bytes::Bytes::new(),
        1,
    );
    http.withhold(Arc::from(
        withheld
            .iter()
            .map(|name| Box::<str>::from(*name))
            .collect::<Vec<_>>(),
    ));
    let mut out = Vec::new();
    http.each_header(|name, value| out.push((name.to_owned(), value.to_vec())));
    out
}

#[test]
fn begin_lent_carriers_a_keys_route_lends_no_client_credential_its_chain_did_not_read() {
    let lent = lent(head(), &["authorization"]);
    for carrier in ["x-api-key", "cookie", "api-key", "x-goog-api-key"] {
        assert!(
            !lent
                .iter()
                .any(|(name, _)| name.eq_ignore_ascii_case(carrier)),
            "{carrier} is a client credential: no plane is lent it, whatever the route's chain read"
        );
    }
    assert_eq!(
        lent,
        vec![
            ("content-type".to_owned(), b"application/json".to_vec()),
            ("x-example-version".to_owned(), b"2023-06-01".to_vec()),
            ("accept".to_owned(), b"application/json".to_vec()),
        ],
        "every other field is lent, as it arrived and in its order"
    );
}

#[test]
fn begin_lent_carriers_the_route_withheld_list_adds_to_the_credential_fields() {
    let mut fields = head();
    fields.push(("x-route-carrier".to_owned(), b"route-secret".to_vec()));
    let lent = lent(fields, &["authorization", "x-route-carrier"]);
    assert!(
        !lent
            .iter()
            .any(|(name, _)| name == "x-route-carrier" || name.eq_ignore_ascii_case("x-api-key")),
        "a route's own carrier and core's credential fields are both withheld: {lent:?}"
    );
    assert_eq!(
        lent.len(),
        3,
        "only the request's own fields are lent: {lent:?}"
    );
}
