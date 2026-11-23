// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! The URL a sender-constrained presentation's proof must name on the native path, what the
//! issuer's verdict means to admission, and the view the chain is handed once the proof is proven.
//! How a head presents its credential is the owner's reading (`busbar-core-oauth2`,
//! `sender_tests`); the proof's own checks are the issuer's and are tested beside it.

use base64::Engine as _;
use busbar_contract::json;

use super::{as_bearer, received_at, verdict};
use crate::auth::native_data::DataRefused;
use crate::inbound::request_snapshot::{ChargedRequestSnapshot, SnapshotInput};
use crate::issuer::seam::{Issued, IssuerVerdict};
use crate::limits::process_admission::{AdmissionClass, ProcessAdmission};

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

/// The field the proof is carried in, as the owner names it (`issuer::seam::proof_field`).
const PROOF_FIELD: &str = "dpop";

fn jwt(claims: json::Value) -> String {
    format!(
        "{}.{}.c2ln",
        B64.encode(r#"{"alg":"ES256","typ":"at+jwt"}"#),
        B64.encode(claims.to_string())
    )
}

fn bound() -> String {
    jwt(json::json!({ "sub": "a", "cnf": { "jkt": "abc" } }))
}

#[test]
fn the_proof_names_the_public_origin_and_the_path_as_received() {
    assert_eq!(
        received_at("https://gw.example.com/example", "/example").as_deref(),
        Some("https://gw.example.com/example")
    );
    assert_eq!(
        received_at(
            "https://gw.example.com:8443/example?x=1#frag",
            "/example/messages"
        )
        .as_deref(),
        Some("https://gw.example.com:8443/example/messages"),
        "no query and no fragment; the port is part of the origin"
    );
    assert_eq!(
        received_at("https://gw.example.com", "/example").as_deref(),
        Some("https://gw.example.com/example")
    );
    for (public, path) in [
        ("gw.example.com/example", "/example"),
        ("https:///example", "/example"),
        ("ftp://gw.example.com/example", "/example"),
        ("https://gw.example.com/example", "example"),
        ("https://gw.example.com/example", ""),
        ("https://gw.example.com/example", "/example?x=1"),
        ("https://gw.example.com/example", "/example#frag"),
        ("https://user@gw.example.com/example", "/example"),
    ] {
        assert_eq!(
            received_at(public, path),
            None,
            "{public} {path}: no URL can be stated, so no proof can match it"
        );
    }
}

#[test]
fn only_a_proven_verdict_is_an_admission() {
    let issued = |bound: bool| Issued {
        subject: Some("user-1".to_owned()),
        client: "client-1".to_owned(),
        scopes: Vec::new(),
        audience: "https://gw.example.com/example".to_owned(),
        bound,
        live_until_s: 4_102_444_800,
    };
    assert_eq!(verdict(IssuerVerdict::Live(issued(true))), Ok(issued(true)));
    for refused in [
        IssuerVerdict::Dead,
        IssuerVerdict::NotMine,
        IssuerVerdict::Live(issued(false)),
    ] {
        assert_eq!(
            verdict(refused.clone()),
            Err(DataRefused::Credential),
            "{refused:?} is the one 401: the reason is logged, never answered"
        );
    }
    assert_eq!(
        verdict(IssuerVerdict::Unavailable),
        Err(DataRefused::Unavailable),
        "a store that cannot answer is never an admission"
    );
}

#[test]
fn a_proven_token_reaches_the_chain_as_a_bearer_and_its_proof_reaches_nobody() {
    let budget = ProcessAdmission::with_limits(2, 8192, 0);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let token = bound();
    let presented = format!("dPoP {token}");
    let headers: [(&str, &[u8]); 4] = [
        ("content-type", b"application/json"),
        ("Authorization", presented.as_bytes()),
        ("DPoP", b"a.b.c"),
        ("x-example-session", b"s1"),
    ];
    let original = ChargedRequestSnapshot::capture(
        SnapshotInput {
            method: "POST",
            path: "/example",
            query: "a=1",
            query_present: true,
            authority: "gw.example.com",
            headers: headers.iter().copied(),
            peer: "192.0.2.1:123",
            tls_peer_cert: b"certificate",
            body: b"{\"jsonrpc\":\"2.0\"}",
            now_s: 10,
        },
        &request,
    )
    .unwrap();
    let view =
        as_bearer(&original, &token, PROOF_FIELD).expect("the view fits the request's budget");
    let bearer = format!("Bearer {token}");
    assert_eq!(
        view.headers().collect::<Vec<_>>(),
        vec![
            ("content-type", b"application/json".as_slice()),
            ("Authorization", bearer.as_bytes()),
            ("x-example-session", b"s1".as_slice()),
        ],
        "the scheme is rewritten in place and the spent proof is dropped; nothing else moves"
    );
    assert_eq!(view.method(), original.method());
    assert_eq!(view.target(), original.target());
    assert_eq!(view.path(), original.path());
    assert_eq!(view.query(), original.query());
    assert_eq!(view.query_present(), original.query_present());
    assert_eq!(view.authority(), original.authority());
    assert_eq!(view.peer(), original.peer());
    assert_eq!(view.tls_peer_cert(), original.tls_peer_cert());
    assert_eq!(view.body(), original.body());
    assert_eq!(view.now_s(), original.now_s());
    assert!(view.request().same_request(original.request()));
}

#[test]
fn a_view_the_request_cannot_pay_for_is_refused() {
    let budget = ProcessAdmission::with_limits(2, 96, 0);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let headers: [(&str, &[u8]); 1] = [("authorization", b"DPoP a.b.c")];
    let original = ChargedRequestSnapshot::capture(
        SnapshotInput {
            method: "POST",
            path: "/example",
            query: "",
            query_present: false,
            authority: "gw.example.com",
            headers: headers.iter().copied(),
            peer: "",
            tls_peer_cert: b"",
            body: b"",
            now_s: 10,
        },
        &request,
    )
    .unwrap();
    assert_eq!(
        as_bearer(&original, "a.b.c", PROOF_FIELD).err(),
        Some(DataRefused::Capacity)
    );
}

/// A proven DPoP request's body is charged once (OPEN-3 row 10): the view the chain is handed
/// pays only for its restated head, never again for the body. A body the request's budget admits
/// without DPoP is admitted with it.
#[test]
fn dpop_body_charged_once() {
    let body = vec![b'x'; 4096];
    // Room for the body once with its head and its restated head, never for the body twice.
    let cap = u32::try_from(body.len() + body.len() / 2).unwrap();
    let token = bound();
    let bearer = format!("Bearer {token}");
    let presented = format!("DPoP {token}");
    let capture = |request: &crate::limits::process_admission::RequestLease,
                   headers: &[(&'static str, &[u8])]| {
        ChargedRequestSnapshot::capture(
            SnapshotInput {
                method: "POST",
                path: "/example",
                query: "",
                query_present: false,
                authority: "gw.example.com",
                headers: headers.iter().copied(),
                peer: "192.0.2.1:123",
                tls_peer_cert: b"",
                body: &body,
                now_s: 10,
            },
            request,
        )
    };

    // Without DPoP: the body is admitted.
    let budget = ProcessAdmission::with_limits(2, cap, 0);
    let request = budget.try_enter(AdmissionClass::Data).unwrap();
    let plain = capture(
        &request,
        &[
            ("content-type", b"application/json"),
            ("authorization", bearer.as_bytes()),
        ],
    )
    .expect("the body fits the request's budget");
    drop(plain);
    assert_eq!(budget.used(), (0, 0));

    // With DPoP: the same body is admitted, and the view pays for its head alone.
    let original = capture(
        &request,
        &[
            ("content-type", b"application/json"),
            ("authorization", presented.as_bytes()),
            ("dpop", b"a.b.c"),
        ],
    )
    .expect("the body fits the request's budget");
    let before = budget.used();
    let view = as_bearer(&original, &token, PROOF_FIELD)
        .expect("a proven body is admitted as it is without DPoP");
    let head = 2 * 16
        + "content-type".len()
        + "application/json".len()
        + "authorization".len()
        + bearer.len();
    assert_eq!(
        budget.used(),
        (before.0 + head, before.1 + head),
        "the view is charged exactly its restated head; the body is not charged again"
    );
    assert_eq!(view.body(), original.body());
    assert_eq!(&view.body_bytes()[..], body.as_slice());
    assert_eq!(view.method(), "POST");
    assert_eq!(view.target(), "/example");
    assert!(view.request().same_request(original.request()));
    drop(original);
    // The view keeps the original's body alive, still charged once.
    assert_eq!(view.body(), body.as_slice());
    drop(view);
    assert_eq!(budget.used(), (0, 0));
}
