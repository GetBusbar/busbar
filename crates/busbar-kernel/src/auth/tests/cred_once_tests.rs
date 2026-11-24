// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! CRED-ONCE (HOT-5): a request's credential head is walked once and a presented JWT decoded
//! once by the engine, whatever judges read it (the sender constraint, the bound-carrier scan,
//! the audience pre-filter, core's own keys and issued credentials). 1.5.5 extracted the caller's
//! credential once (`auth/mod.rs`, `extract_client_token`).
//!
//! And every edge line keeps the outcome each judge gave it before the reads were carried: a
//! non-text carrier, an empty one, a decoy first bearer, a bound token on a later line, a
//! core-signed token where no `keys` member judges it, duplicate carriers. Each row is the
//! route's own preparation of one request, so the judges run in the order the route runs them.

use super::*;

/// The route's preparation of one request carrying exactly `fields` (any bytes), and the head
/// walks and JWT decodes it cost on this thread.
async fn prepared_counting(
    f: &Fixture,
    stream: u64,
    fields: &[(&str, &[u8])],
) -> (Result<(), DataRefused>, (u64, u64)) {
    let fields = fields
        .iter()
        .map(|(name, value)| ((*name).to_owned(), value.to_vec()))
        .collect();
    let (mut request, _wire, cx, _owner) = arrival_with(f, stream, fields, b"admin-body");
    let preparation = request.begin_data_preparation().unwrap();
    let before = busbar_contract::work_count::auth_reads_here();
    let judged = f
        .route
        .prepare(preparation, cx)
        .await
        .map(drop)
        .map_err(|failed| failed.reason());
    let after = busbar_contract::work_count::auth_reads_here();
    (judged, (after.0 - before.0, after.1 - before.1))
}

async fn outcome(f: &Fixture, stream: u64, fields: &[(&str, &[u8])]) -> Result<(), DataRefused> {
    prepared_counting(f, stream, fields).await.0
}

fn bound_jwt() -> String {
    jwt(&format!(
        r#"{{"sub":"client","aud":"{PLANE_A}","cnf":{{"jkt":"abc"}}}}"#
    ))
}

/// A JWT the audience pre-filter refuses is judged by one walk of the head and, by the engine,
/// one decode: the owner's sender-constraint reading decodes it once more (its seam is handed a
/// token, not a decode), so two in all. Before CRED-ONCE: 3 walks and 3 decodes.
#[tokio::test(flavor = "current_thread")]
async fn a_jwt_request_walks_its_head_once_and_decodes_its_token_once_per_reader() {
    crate::issuer::issuer_seam_tests::owner();
    let (f, port) = bound_route();
    let foreign = format!("Bearer {}", minted_for(PLANE_B));
    let (judged, (walks, decodes)) =
        prepared_counting(&f, 1, &[("authorization", foreign.as_bytes())]).await;
    assert_eq!(judged, Err(DataRefused::Credential));
    assert_eq!(walks, 1, "one walk of the credential head");
    assert_eq!(
        decodes, 2,
        "one decode by the engine, one by the owner's constraint reading"
    );
    assert_eq!(port.calls.load(Ordering::SeqCst), 0);
}

/// A core-signed token on a route whose chain names no `keys` is refused by one walk and no
/// decode (a core token is never parsed as a JWT). Before CRED-ONCE: 2 walks.
#[tokio::test(flavor = "current_thread")]
async fn a_keyed_request_walks_its_head_once() {
    crate::issuer::issuer_seam_tests::owner();
    let (f, port) = bound_route();
    let (judged, (walks, decodes)) =
        prepared_counting(&f, 1, &[("authorization", &b"Bearer bbk_e30.c2ln"[..])]).await;
    assert_eq!(judged, Err(DataRefused::Credential));
    assert_eq!(walks, 1, "one walk of the credential head");
    assert_eq!(decodes, 0, "a core-signed token is not decoded as a JWT");
    assert_eq!(port.calls.load(Ordering::SeqCst), 0);
}

/// Every edge row of CRED-ONCE.md, by its outcome on the route. Each held before the reads were
/// carried and must hold after.
#[tokio::test(flavor = "current_thread")]
async fn every_edge_line_keeps_its_judges_outcome() {
    crate::issuer::issuer_seam_tests::owner();
    let (f, port) = bound_route();
    let own = minted_for(PLANE_A);
    let own_bearer = format!("Bearer {own}");
    let foreign = minted_for(PLANE_B);
    let foreign_bearer = format!("Bearer {foreign}");
    let bound = bound_jwt();
    let bound_bearer = format!("Bearer {bound}");
    let padded_bound = format!(" {bound} ");
    let dpop = format!("DPoP {bound}");
    let not_text: &[u8] = b"\xff\xfe";
    let rows: Vec<(&str, Vec<(&str, &[u8])>, Result<(), DataRefused>)> = vec![
        // Non-UTF8: REFUSED on a chain carrier (the audience pre-filter: it states no audience).
        (
            "non-utf8 carrier",
            vec![
                ("authorization", own_bearer.as_bytes()),
                ("x-api-key", not_text),
            ],
            Err(DataRefused::Credential),
        ),
        // Non-UTF8: SKIPPED on `authorization` by the scan and the pre-filter; the chain judges.
        (
            "non-utf8 authorization beside a carrier",
            vec![("authorization", not_text), ("x-api-key", own.as_bytes())],
            Ok(()),
        ),
        // Empty: an empty chain carrier presents nothing to the pre-filter.
        (
            "empty carrier",
            vec![
                ("authorization", own_bearer.as_bytes()),
                ("x-api-key", &b""[..]),
            ],
            Ok(()),
        ),
        // Empty bearer token: opaque to the pre-filter, refused.
        (
            "empty bearer",
            vec![("authorization", &b"Bearer "[..])],
            Err(DataRefused::Credential),
        ),
        // Decoy first bearer: every occurrence is read, the later foreign one refuses.
        (
            "decoy first bearer",
            vec![
                ("authorization", own_bearer.as_bytes()),
                ("authorization", foreign_bearer.as_bytes()),
            ],
            Err(DataRefused::Credential),
        ),
        // A key-bound token on a later line, as a bearer: refused (sender constraint).
        (
            "bound bearer on a later line",
            vec![
                ("authorization", own_bearer.as_bytes()),
                ("authorization", bound_bearer.as_bytes()),
            ],
            Err(DataRefused::Credential),
        ),
        // A key-bound token in a carrier, padded: still refused.
        (
            "padded bound carrier",
            vec![("x-api-key", padded_bound.as_bytes())],
            Err(DataRefused::Credential),
        ),
        // A proof-of-possession presentation this deployment cannot prove: refused, never
        // restated (the restated head is rebuilt only for a proven one).
        (
            "dpop unproven",
            vec![("authorization", dpop.as_bytes()), ("dpop", &b"a.b.c"[..])],
            Err(DataRefused::Credential),
        ),
        // A core-signed token on a chain without `keys`, on any carrier: refused, never handed
        // to an instance.
        (
            "core-signed on authorization",
            vec![("authorization", &b"Bearer bbk_e30.c2ln"[..])],
            Err(DataRefused::Credential),
        ),
        (
            "core-signed on a carrier",
            vec![("x-api-key", &b"bbd_e30.c2ln"[..])],
            Err(DataRefused::Credential),
        ),
        // Duplicate carriers, both this plane's: every one is read, the chain judges.
        (
            "duplicate carriers",
            vec![("x-api-key", own.as_bytes()), ("x-api-key", own.as_bytes())],
            Ok(()),
        ),
    ];
    let mut admitted = 0;
    for (stream, (row, fields, expected)) in (1_u64..).zip(rows) {
        let judged = outcome(&f, stream, &fields).await;
        assert_eq!(judged, expected, "{row}");
        admitted += usize::from(judged.is_ok());
    }
    assert_eq!(
        port.calls.load(Ordering::SeqCst),
        admitted,
        "only an admitted row reaches the verifier"
    );
}
