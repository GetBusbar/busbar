// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! What a head presents as a sender-constrained credential, as the owner reads it for core
//! (`seam_constraint`). The proof's own checks (signature, `htm`, `htu`, `iat`, `jti`, `ath`,
//! `cnf.jkt`) are the issuer's and are tested beside it (`native_dpop_tests`).

use base64::Engine as _;
use busbar_contract::json;

use busbar_kernel::issuer::seam::{Constraint, ConstraintRefusal, LineVerdict};

use super::seam_constraint;

const B64: base64::engine::GeneralPurpose = base64::engine::general_purpose::URL_SAFE_NO_PAD;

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

fn unbound() -> String {
    jwt(json::json!({ "sub": "a" }))
}

/// The route's chain reads `x-second-key` beside `authorization`.
fn reads(name: &str) -> bool {
    name.eq_ignore_ascii_case("x-second-key")
}

fn presented<'h>(head: &'h [(&'h str, String)]) -> Constraint<'h> {
    seam_constraint(
        &mut head.iter().map(|(name, value)| (*name, value.as_bytes())),
        &reads,
        &mut |_| {},
    )
}

#[test]
fn an_unbound_token_is_unaffected() {
    for head in [
        vec![],
        vec![("authorization", format!("Bearer {}", unbound()))],
        vec![("authorization", "Bearer an-opaque-key".to_string())],
        vec![("x-second-key", unbound())],
        vec![("authorization", "Basic dXNlcjpwYXNz".to_string())],
        // A proof header beside an ordinary bearer proves nothing and changes nothing.
        vec![
            ("authorization", format!("Bearer {}", unbound())),
            ("dpop", "a.b.c".to_string()),
        ],
    ] {
        assert_eq!(presented(&head), Constraint::Unbound, "{head:?}");
    }
}

#[test]
fn a_bound_token_used_as_a_bearer_is_refused() {
    for head in [
        vec![("authorization", format!("Bearer {}", bound()))],
        vec![("Authorization", format!("bearer {}", bound()))],
        vec![("x-second-key", bound())],
        // Behind a decoy first bearer, and with a proof header that no DPoP scheme asks for.
        vec![
            ("authorization", format!("Bearer {}", unbound())),
            ("authorization", format!("Bearer {}", bound())),
        ],
        vec![
            ("authorization", format!("Bearer {}", bound())),
            ("dpop", "a.b.c".to_string()),
        ],
    ] {
        assert_eq!(
            presented(&head),
            Constraint::Refused(ConstraintRefusal::BoundBearer),
            "{head:?}"
        );
    }
}

#[test]
fn a_dpop_presentation_is_one_token_and_one_proof() {
    let token = bound();
    for scheme in ["DPoP", "dpop", "DPOP"] {
        let head = [
            ("authorization", format!("{scheme} {token}")),
            ("DPoP", "a.b.c".to_string()),
            ("content-type", "application/json".to_string()),
        ];
        assert_eq!(
            presented(&head),
            Constraint::Proof {
                authorization: &head[0].1,
                token: &token,
                proof: "a.b.c"
            },
            "{scheme}"
        );
    }
}

#[test]
fn a_dpop_presentation_without_exactly_one_proof_is_refused() {
    let token = bound();
    let none = [("authorization", format!("DPoP {token}"))];
    assert_eq!(
        presented(&none),
        Constraint::Refused(ConstraintRefusal::NotOneProof),
        "a bound token WITHOUT a proof"
    );
    let two = [
        ("authorization", format!("DPoP {token}")),
        ("dpop", "a.b.c".to_string()),
        ("dpop", "d.e.f".to_string()),
    ];
    assert_eq!(
        presented(&two),
        Constraint::Refused(ConstraintRefusal::NotOneProof),
        "RFC 9449 s4.3 (1): not more than one DPoP header"
    );
    let not_text: [(&str, &[u8]); 2] = [("authorization", b"DPoP a.b.c"), ("dpop", &[0xff, 0xfe])];
    assert_eq!(
        seam_constraint(&mut not_text.iter().copied(), &reads, &mut |_| {}),
        Constraint::Refused(ConstraintRefusal::NotOneProof)
    );
}

#[test]
fn a_dpop_presentation_beside_any_other_credential_is_refused() {
    let token = bound();
    let proof = ("dpop", "a.b.c".to_string());
    for other in [
        ("authorization", format!("Bearer {}", unbound())),
        ("authorization", format!("DPoP {token}")),
        ("authorization", "Basic dXNlcjpwYXNz".to_string()),
        ("x-second-key", "an-opaque-key".to_string()),
        ("x-second-key", bound()),
    ] {
        let head = [
            ("authorization", format!("DPoP {token}")),
            other.clone(),
            proof.clone(),
        ];
        assert_eq!(
            presented(&head),
            Constraint::Refused(ConstraintRefusal::NotOneCredential),
            "beside {other:?}: a proven token never shares the head with another credential"
        );
    }
    let empty = [("authorization", "DPoP ".to_string()), proof];
    assert_eq!(
        presented(&empty),
        Constraint::Refused(ConstraintRefusal::NotOneCredential)
    );
}

/// CRED-ONCE: the one reading states a verdict for every line that presents a token as a bearer
/// (a `Bearer` `authorization` line, a text carrier the route reads), by its position, and for no
/// other line (a proof field, another scheme, a header the route does not read, a carrier that is
/// not text). Core consumes these verdicts and asks nothing more of a line.
#[test]
fn every_bearer_line_gets_its_one_verdict_by_position() {
    let not_text: &[u8] = &[0xff, 0xfe];
    let unbound_bearer = format!("Bearer {}", unbound());
    let bound_bearer = format!("Bearer {}", bound());
    let bound_carrier = format!(" {} ", bound());
    let unread = bound();
    let head: [(&str, &[u8]); 8] = [
        ("authorization", unbound_bearer.as_bytes()),
        ("dpop", b"a.b.c"),
        ("x-other", unread.as_bytes()),
        ("authorization", b"Basic dXNlcjpwYXNz"),
        ("x-second-key", bound_carrier.as_bytes()),
        ("x-second-key", not_text),
        ("authorization", bound_bearer.as_bytes()),
        ("x-second-key", b""),
    ];
    let mut verdicts = Vec::new();
    let constraint = seam_constraint(&mut head.iter().copied(), &reads, &mut |verdict| {
        verdicts.push(verdict)
    });
    assert_eq!(
        constraint,
        Constraint::Refused(ConstraintRefusal::BoundBearer)
    );
    assert_eq!(
        verdicts,
        vec![
            LineVerdict {
                at: 0,
                bound: false
            },
            LineVerdict { at: 4, bound: true },
            LineVerdict { at: 6, bound: true },
            LineVerdict {
                at: 7,
                bound: false
            },
        ]
    );
}

/// CRED-ONCE designer 2A: core no longer asks `bound` of a line on a native route; it takes the
/// line's verdict from this one reading. So the two must be one function: over every row of the
/// kernel's differential edge table (`cred_once_tests.rs`), each line the route reads as a token
/// gets exactly one verdict, and that verdict IS `seam_bound` of its token; no other line gets one.
#[test]
fn every_line_verdict_is_seam_bound_of_its_token_over_the_edge_table() {
    let not_text: &[u8] = &[0xff, 0xfe];
    let unbound = unbound();
    let bound = bound();
    let unbound_bearer = format!("Bearer {unbound}");
    let bound_bearer = format!("Bearer {bound}");
    let padded_bound = format!(" {bound} ");
    let dpop = format!("DPoP {bound}");
    let long_carrier = format!("{unbound}{}", " ".repeat(64 * 1024));
    let mut many: Vec<(&str, &[u8])> = vec![("authorization", unbound_bearer.as_bytes())];
    many.extend(std::iter::repeat_n(
        ("x-second-key", unbound.as_bytes()),
        300,
    ));
    let rows: Vec<Vec<(&str, &[u8])>> = vec![
        vec![("x-other", &b"v"[..])],
        vec![
            ("authorization", unbound_bearer.as_bytes()),
            ("x-second-key", not_text),
        ],
        vec![
            ("authorization", not_text),
            ("x-second-key", unbound.as_bytes()),
        ],
        vec![
            ("authorization", unbound_bearer.as_bytes()),
            ("x-second-key", &b""[..]),
        ],
        vec![("authorization", &b"Bearer "[..])],
        vec![
            ("authorization", unbound_bearer.as_bytes()),
            ("authorization", bound_bearer.as_bytes()),
        ],
        vec![("x-second-key", padded_bound.as_bytes())],
        vec![("authorization", dpop.as_bytes()), ("dpop", &b"a.b.c"[..])],
        vec![("authorization", &b"Bearer bbk_e30.c2ln"[..])],
        vec![("x-second-key", &b"bbd_e30.c2ln"[..])],
        vec![
            ("authorization", &b"Bearer bbk_e30.c2ln"[..]),
            ("x-second-key", unbound.as_bytes()),
        ],
        vec![
            ("x-second-key", bound.as_bytes()),
            ("x-second-key", bound.as_bytes()),
        ],
        vec![
            ("authorization", &b"Basic dXNlcjpwYXNz"[..]),
            ("x-other", bound.as_bytes()),
        ],
        vec![("x-second-key", long_carrier.as_bytes())],
        many,
    ];
    // A route that reads only `x-second-key` beside `authorization`, and one whose member also
    // declares the proof field as its proof carrier.
    let with_proof = |name: &str| reads(name) || name.eq_ignore_ascii_case("dpop");
    let readers: [&dyn Fn(&str) -> bool; 2] = [&reads, &with_proof];
    for reads in readers {
        for (row, head) in rows.iter().enumerate() {
            let mut stated = std::collections::BTreeMap::new();
            seam_constraint(&mut head.iter().copied(), reads, &mut |verdict| {
                assert!(
                    stated.insert(verdict.at, verdict.bound).is_none(),
                    "row {row}: line {} stated twice",
                    verdict.at
                );
            });
            let expected: std::collections::BTreeMap<usize, bool> = head
                .iter()
                .enumerate()
                .filter_map(|(at, (name, value))| {
                    let text = std::str::from_utf8(value).ok()?;
                    let token = if name.eq_ignore_ascii_case("authorization") {
                        let (scheme, token) = text.split_once(' ')?;
                        scheme.eq_ignore_ascii_case("Bearer").then_some(token)?
                    } else if reads(name) {
                        text
                    } else {
                        return None;
                    };
                    Some((at, super::seam_bound(token.trim())))
                })
                .collect();
            assert_eq!(stated, expected, "row {row}");
        }
    }
}
