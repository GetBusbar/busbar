// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! E04 (BOUNDARY-AUDIT KR-B10/B11): the head fields a client's credential travels in are core's
//! generic three (`authorization`, `proxy-authorization`, `cookie`) plus every carrier an admitted
//! auth instance declares, computed when the instance is admitted. A carrier no list in core names
//! (`x-corp-key`) is withheld from every plane once an instance declares it, on a route whose own
//! chain never read it as on one that did, and it is never lent to the plane that builds the
//! upstream request.

use crate::plane_driver::port::{
    declare_auth_carriers, declare_carriers, is_client_credential, HttpHead, HttpIn,
};
use busbar_plugin_abi::fail::CallError;
use busbar_plugin_abi::host_side::caller::BoxFut;
use busbar_ports::auth::{
    AuthIn, AuthPort, CarrierPlace, DeclaredCarrier, LoginAnswer, LoginIn, OutboundAnswer,
    ServeIn, ServeOut, UpstreamIn, Verify,
};
use busbar_ports::{CallCx, PortError};

/// A carrier no other test in this process declares: the property is read before and after.
const CORP: &str = "X-Strip-Declared-Corp-Key";

fn lent(http: &HttpIn) -> Vec<String> {
    let mut names = Vec::new();
    http.each_header(|name, _| names.push(name.to_ascii_lowercase()));
    names
}

fn request() -> HttpIn {
    HttpIn::new(
        HttpHead::Text {
            method: "POST".into(),
            path: "/v1/anything".into(),
            query: String::new(),
            headers: vec![
                ("accept".to_owned(), b"application/json".to_vec()),
                (
                    "x-strip-declared-corp-key".to_owned(),
                    b"corp-secret".to_vec(),
                ),
                ("Authorization".to_owned(), b"Bearer caller-secret".to_vec()),
                (
                    "Proxy-Authorization".to_owned(),
                    b"Basic proxy-secret".to_vec(),
                ),
                ("Cookie".to_owned(), b"session=caller-secret".to_vec()),
            ],
        },
        bytes::Bytes::new(),
        1,
    )
}

#[test]
fn strip_declared_carriers_withholds_an_instance_declared_carrier_from_every_plane() {
    // Core's own three are withheld whatever is admitted.
    for field in ["authorization", "PROXY-AUTHORIZATION", "Cookie"] {
        assert!(is_client_credential(field), "{field} is always withheld");
    }

    // An auth instance declares `x-strip-declared-corp-key` (its D_CRED_HEADER) when admitted.
    declare_carriers([CORP]);

    assert!(
        is_client_credential("x-strip-declared-corp-key"),
        "a declared carrier is a client credential field, whatever its case"
    );
    let names = lent(&request());
    assert_eq!(
        names,
        vec!["accept".to_owned()],
        "the plane (which builds the upstream request) is lent no credential carrier"
    );
}

#[test]
fn strip_declared_carriers_never_withholds_a_field_nobody_declared() {
    declare_carriers(["x-strip-declared-other"]);
    assert!(!is_client_credential("x-strip-declared-never-declared"));
    assert!(!is_client_credential("accept"));
    // A declaration is a header name: an empty or ill-formed one declares nothing.
    declare_carriers(["", "bad name", "x-strip\u{00e9}"]);
    assert!(!is_client_credential(""));
    assert!(!is_client_credential("bad name"));
}
