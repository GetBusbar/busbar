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
    AuthIn, AuthPort, CarrierPlace, DeclaredCarrier, LoginAnswer, LoginIn, OutboundAnswer, ServeIn,
    ServeOut, UpstreamIn, Verify,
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

/// An auth image that states its carriers only as `D_CARRIER` (1.6; `D_CRED_HEADER` retires in phase 2), no
/// `D_CRED_HEADER`. It answers no call: only what it declares is read.
struct CarrierOnly {
    carriers: Box<[DeclaredCarrier]>,
}

fn not_declared<'a, T: Send + 'a>() -> BoxFut<'a, Result<T, PortError>> {
    Box::pin(async { Err(PortError::Call(CallError::NotDeclared)) })
}

impl AuthPort for CarrierOnly {
    fn facts(&self) -> u64 {
        0
    }
    fn cred_headers(&self) -> &[Box<str>] {
        &[]
    }
    fn carriers(&self) -> &[DeclaredCarrier] {
        &self.carriers
    }
    fn issued_kind(&self) -> Option<&str> {
        None
    }
    fn verify<'a>(&'a self, _: CallCx, _: &AuthIn<'_>, _: Option<&[u8]>) -> Verify<'a> {
        Verify::Done(Err(PortError::Call(CallError::NotDeclared)))
    }
    fn login<'a>(
        &'a self,
        _: CallCx,
        _: LoginIn<'a>,
    ) -> BoxFut<'a, Result<LoginAnswer, PortError>> {
        not_declared()
    }
    fn outbound<'a>(
        &'a self,
        _: CallCx,
        _: &'a UpstreamIn<'a>,
    ) -> BoxFut<'a, Result<OutboundAnswer, PortError>> {
        not_declared()
    }
    fn refresh<'a>(&'a self, _: CallCx) -> BoxFut<'a, Result<Option<u32>, PortError>> {
        not_declared()
    }
    fn serve<'a>(
        &'a self,
        _: CallCx,
        _: &'a ServeIn<'a>,
    ) -> BoxFut<'a, Result<ServeOut, PortError>> {
        not_declared()
    }
}

fn carrier(place: CarrierPlace, field: &str, proof: bool) -> DeclaredCarrier {
    DeclaredCarrier {
        place,
        field: field.into(),
        scheme: None,
        proof,
    }
}

#[test]
fn strip_declared_carriers_withholds_every_header_carrier_an_admitted_image_states_as_d_carrier() {
    let port = CarrierOnly {
        carriers: Box::new([
            carrier(CarrierPlace::Header, "x-strip-carrier-only-key", false),
            // A sender-constraint proof rides beside the credential: it is the caller's too.
            carrier(CarrierPlace::Header, "x-strip-carrier-only-proof", true),
            // A cookie carrier names a cookie, not a head field: `cookie` itself is always withheld.
            carrier(CarrierPlace::Cookie, "x-strip-carrier-only-cookie", false),
        ]),
    };
    assert!(!is_client_credential("x-strip-carrier-only-key"));
    assert!(!is_client_credential("x-strip-carrier-only-proof"));

    // The instance is admitted (root `AuthSet::new`).
    declare_auth_carriers(&port);

    assert!(
        is_client_credential("x-strip-carrier-only-key"),
        "a D_CARRIER header carrier is a client credential field once its instance is admitted"
    );
    assert!(
        is_client_credential("X-Strip-Carrier-Only-Proof"),
        "a D_CARRIER proof header is withheld like the credential it binds"
    );
    assert!(is_client_credential("cookie"));
    assert!(
        !is_client_credential("x-strip-carrier-only-cookie"),
        "a cookie name is not a head field"
    );

    let lent = lent(&HttpIn::new(
        HttpHead::Text {
            method: "POST".into(),
            path: "/v1/anything".into(),
            query: String::new(),
            headers: vec![
                ("accept".to_owned(), b"application/json".to_vec()),
                (
                    "x-strip-carrier-only-key".to_owned(),
                    b"key-secret".to_vec(),
                ),
                ("x-strip-carrier-only-proof".to_owned(), b"proof".to_vec()),
            ],
        },
        bytes::Bytes::new(),
        1,
    ));
    assert_eq!(
        lent,
        vec!["accept".to_owned()],
        "the plane is lent no carrier the admitted image states"
    );
}

fn with_query(query: &str) -> HttpIn {
    HttpIn::new(
        HttpHead::Text {
            method: "GET".into(),
            path: "/v1/anything".into(),
            query: query.into(),
            headers: vec![("accept".to_owned(), b"application/json".to_vec())],
        },
        bytes::Bytes::new(),
        1,
    )
}

/// C18: a `CF_QUERY` carrier an admitted image states is the caller's credential on every route,
/// as a header carrier is (`DeclaredCarrier`: core strips every declared carrier of every admitted
/// instance from upstream requests). The plane builds the upstream target from the query it is
/// lent, so it is never lent that parameter, raw or form-encoded, on a route whose chain never read
/// it as on one that did; every other parameter is lent as it arrived.
#[test]
fn strip_declared_carriers_withholds_a_query_carrier_an_admitted_image_states_from_the_lent_query()
{
    let port = CarrierOnly {
        carriers: Box::new([carrier(CarrierPlace::Query, "x_strip_query_token", false)]),
    };
    let query = "page=2&x_strip_query_token=raw-secret&q=a%20b&x%5Fstrip_query_token=coded-secret";
    assert_eq!(
        &*with_query(query).query(),
        query,
        "nothing is withheld before an instance declares it"
    );

    // The instance is admitted (root `AuthSet::new`).
    declare_auth_carriers(&port);

    assert_eq!(
        &*with_query(query).query(),
        "page=2&q=a%20b",
        "the plane is lent no query carrier an admitted image states"
    );
    assert_eq!(&*with_query("x_strip_query_token=only").query(), "");
    assert_eq!(
        &*with_query("page=2&q=x").query(),
        "page=2&q=x",
        "a query holding no carrier is lent as it arrived"
    );
    assert!(
        !is_client_credential("x_strip_query_token"),
        "a query carrier is not a head field"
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
