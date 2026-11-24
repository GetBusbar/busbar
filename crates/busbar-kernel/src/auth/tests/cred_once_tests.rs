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

/// A JWT the audience pre-filter refuses is judged by one walk of the head and two decodes: the
/// owner's one reading of each line (`issuer::seam::constraint`, which answers the head's sender
/// constraint AND each line's bound verdict, consumed by the bound-carrier scan), and core's own
/// audience pre-filter. The bound-carrier scan no longer asks the owner again (designer ruling on
/// CRED-ONCE, 2026-11-24: the owner is asked once per line and returns its verdict per line).
/// Before CRED-ONCE: 3 walks and 3 decodes.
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
        "the owner's one reading of each line and the audience pre-filter each decode once"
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

/// An owner whose two answers DISAGREE (in its one reading, the head's constraint says `Unbound`
/// while the line's verdict says key-bound, for the same token): the request is refused, by the
/// bound-carrier scan consuming the line's verdict (designer ruling on CRED-ONCE, 2026-11-24).
/// The token otherwise passes: it is a JWT for this plane's audience, which the chain admits.
#[tokio::test(flavor = "current_thread")]
async fn an_owner_whose_two_answers_disagree_is_refused() {
    crate::issuer::issuer_seam_tests::owner();
    let (f, port) = bound_route();
    let own = minted_for(PLANE_A);
    let (signed, _) = own.rsplit_once('.').expect("a JWT");
    let disagreeing = format!(
        "{signed}.{}",
        crate::issuer::issuer_seam_tests::DISAGREEING_SIGNATURE
    );
    let as_bearer = format!("Bearer {disagreeing}");
    // The control: the same claims with an ordinary signature segment are admitted.
    assert_eq!(
        outcome(&f, 1, &[("authorization", bearer_line(&own).as_bytes())]).await,
        Ok(())
    );
    for (stream, fields) in [
        (2, vec![("authorization", as_bearer.as_bytes())]),
        (3, vec![("x-api-key", disagreeing.as_bytes())]),
    ] {
        assert_eq!(
            outcome(&f, stream, &fields).await,
            Err(DataRefused::Credential),
            "a line the owner's verdict calls key-bound is refused, whatever its constraint read"
        );
    }
    assert_eq!(port.calls.load(Ordering::SeqCst), 1, "only the control");
}

fn bearer_line(token: &str) -> String {
    format!("Bearer {token}")
}

/// What every judge of the CRED-ONCE.md edge table answers for one head: each cell of a row.
#[derive(Debug, PartialEq, Eq)]
struct Cells {
    /// The owner's sender-constraint reading (variant and refusal reason).
    constraint: String,
    /// The bound-carrier scan refusing core-signed tokens (a chain without `keys`).
    bound_scan: Result<(), DataRefused>,
    /// The same scan letting core-signed tokens through (a chain with `keys`).
    sender_bound_scan: Result<(), DataRefused>,
    /// The audience pre-filter for this plane.
    audience: Result<(), DataRefused>,
    /// The keys scan (`Presented`), as it reads.
    presented: String,
    /// The issued scan: its plain core bearers and the other credentials beside them.
    issued: (Vec<String>, usize),
}

/// THE ORACLE: every judge as it read the head before CRED-ONCE (dev 6f800dadc4,
/// `native_sender.rs` ~158, `native_data.rs` ~1034-1080 and ~1206-1250, `native_keys.rs`
/// ~288-320 and ~404-447), each over its own `with_auth_input` view or `headers()`, verbatim.
fn cells_before(
    snapshot: &crate::inbound::request_snapshot::ChargedRequestSnapshot,
    chain: &NativeChain,
    audience: &str,
) -> Cells {
    let constraint = format!(
        "{:?}",
        crate::issuer::seam::constraint(
            snapshot.headers(),
            |name| chain.reads_header(name),
            |_| {}
        )
    );
    let bound = |refuse_core_signed: bool| -> Result<(), DataRefused> {
        snapshot
            .with_auth_input(|request| {
                for field in request.headers {
                    let name = field.name.get();
                    let Ok(value) = std::str::from_utf8(field.value.get()) else {
                        continue;
                    };
                    let token = if name.eq_ignore_ascii_case("authorization") {
                        let Some((scheme, token)) = value.split_once(' ') else {
                            continue;
                        };
                        if crate::issuer::seam::proof_scheme()
                            .is_some_and(|proof| scheme.eq_ignore_ascii_case(proof))
                        {
                            return Err(DataRefused::Credential);
                        }
                        if !scheme.eq_ignore_ascii_case("Bearer") {
                            continue;
                        }
                        token.trim()
                    } else if chain.reads_header(name) {
                        value
                    } else {
                        continue;
                    };
                    if crate::issuer::seam::bound(token)
                        || (refuse_core_signed
                            && crate::governance::delegate_token::is_core_signed(token))
                    {
                        return Err(DataRefused::Credential);
                    }
                }
                Ok(())
            })
            .map_err(|_| DataRefused::Capacity)?
    };
    let audience = snapshot
        .with_auth_input(|request| {
            for field in request.headers {
                let name = field.name.get();
                let token = if name.eq_ignore_ascii_case("authorization") {
                    let Ok(value) = std::str::from_utf8(field.value.get()) else {
                        continue;
                    };
                    let Some((scheme, token)) = value.split_once(' ') else {
                        continue;
                    };
                    if !scheme.eq_ignore_ascii_case("Bearer") {
                        continue;
                    }
                    token
                } else if chain.reads_header(name) {
                    if field.value.get().is_empty() {
                        continue;
                    }
                    let Ok(value) = std::str::from_utf8(field.value.get()) else {
                        return Err(DataRefused::Credential);
                    };
                    value
                } else {
                    continue;
                };
                match crate::auth::audience::inspect_bearer(token.trim(), audience) {
                    crate::auth::audience::Binding::Mismatch
                    | crate::auth::audience::Binding::Opaque => {
                        return Err(DataRefused::Credential)
                    }
                    crate::auth::audience::Binding::Bound
                    | crate::auth::audience::Binding::Deferred => {}
                }
            }
            Ok(())
        })
        .map_err(|_| DataRefused::Capacity)
        .and_then(|judged| judged);
    let presented = snapshot
        .with_auth_input(|request| {
            format!(
                "{:?}",
                crate::auth::native_keys::Presented::scan(
                    request
                        .headers
                        .iter()
                        .map(|field| (field.name.get(), field.value.get())),
                    |name| chain.reads_header(name),
                )
            )
        })
        .expect("a view of the head");
    let issued = snapshot
        .with_auth_input(|request| {
            let bearers: Vec<String> = request
                .headers
                .iter()
                .filter(|field| field.name.get().eq_ignore_ascii_case("authorization"))
                .filter_map(|field| crate::auth::native_keys::bearer_of(field.value.get()))
                .map(str::to_owned)
                .collect();
            let authorizations = request
                .headers
                .iter()
                .filter(|field| field.name.get().eq_ignore_ascii_case("authorization"))
                .count();
            let others = authorizations - bearers.len()
                + request
                    .headers
                    .iter()
                    .filter(|field| !field.name.get().eq_ignore_ascii_case("authorization"))
                    .filter(|field| {
                        !field.value.get().is_empty() && chain.reads_header(field.name.get())
                    })
                    .count();
            (bearers, others)
        })
        .expect("a view of the head");
    Cells {
        constraint,
        bound_scan: bound(true),
        sender_bound_scan: bound(false),
        audience,
        presented,
        issued,
    }
}

/// The same cells read the CRED-ONCE way: one walk ([`HeadCredentials`]) and every judge over it.
fn cells_after(
    snapshot: &Arc<crate::inbound::request_snapshot::ChargedRequestSnapshot>,
    chain: &NativeChain,
    audience: &str,
) -> Cells {
    let head = crate::auth::native_keys::HeadCredentials::read(Arc::clone(snapshot), chain)
        .expect("the lines are paid for");
    let (bearers, others) = crate::auth::native_keys::issued_lines(&head);
    Cells {
        // The owner is asked once; the scans below consume the line verdicts it stated.
        constraint: format!("{:?}", head.ask_owner(|name| chain.reads_header(name))),
        bound_scan: scan_bound_carriers(&head, chain, true),
        sender_bound_scan: refuse_sender_bound(&head, chain, None),
        audience: refuse_foreign_audience(&head, chain, audience),
        presented: format!(
            "{:?}",
            crate::auth::native_keys::Presented::scan(head.fields(), |name| chain
                .reads_header(name))
        ),
        issued: (bearers.into_iter().map(str::to_owned).collect(), others),
    }
}

/// DIFFERENTIAL (designer condition 1): every cell of every edge row, old reading and new, on the
/// same head. The rows are the edge table's, plus a carrier value longer than a listener head
/// (64 KiB, `ADOPTED_HEAD_MAX`) and more carrier lines than any plugin may name (300, past
/// `MAX_PLUGIN_HEADERS` 64), a disagreeing owner's token, a proven-shape DPoP head, and a
/// core-signed token beside a plain one.
#[tokio::test(flavor = "current_thread")]
async fn every_cell_of_every_edge_row_reads_as_before() {
    crate::issuer::issuer_seam_tests::owner();
    let (f, _port) = bound_route();
    let chain = Arc::clone(&f.route.owners.chain);
    let own = minted_for(PLANE_A);
    let own_bearer = format!("Bearer {own}");
    let foreign_bearer = format!("Bearer {}", minted_for(PLANE_B));
    let bound = bound_jwt();
    let bound_bearer = format!("Bearer {bound}");
    let padded_bound = format!(" {bound} ");
    let dpop = format!("DPoP {bound}");
    let (signed, _) = own.rsplit_once('.').expect("a JWT");
    let disagreeing = format!(
        "Bearer {signed}.{}",
        crate::issuer::issuer_seam_tests::DISAGREEING_SIGNATURE
    );
    let long_carrier = format!("{own}{}", " ".repeat(64 * 1024));
    let not_text: &[u8] = b"\xff\xfe";
    let mut many_carriers: Vec<(&str, &[u8])> = vec![("authorization", own_bearer.as_bytes())];
    many_carriers.extend(std::iter::repeat_n(("x-api-key", own.as_bytes()), 300));
    let rows: Vec<(&str, Vec<(&str, &[u8])>)> = vec![
        ("no credential", vec![("x-other", &b"v"[..])]),
        (
            "non-utf8 carrier",
            vec![
                ("authorization", own_bearer.as_bytes()),
                ("x-api-key", not_text),
            ],
        ),
        (
            "non-utf8 authorization",
            vec![("authorization", not_text), ("x-api-key", own.as_bytes())],
        ),
        (
            "empty carrier",
            vec![
                ("authorization", own_bearer.as_bytes()),
                ("x-api-key", &b""[..]),
            ],
        ),
        ("empty bearer", vec![("authorization", &b"Bearer "[..])]),
        (
            "decoy first bearer",
            vec![
                ("authorization", own_bearer.as_bytes()),
                ("authorization", foreign_bearer.as_bytes()),
            ],
        ),
        (
            "bound bearer on a later line",
            vec![
                ("authorization", own_bearer.as_bytes()),
                ("authorization", bound_bearer.as_bytes()),
            ],
        ),
        (
            "padded bound carrier",
            vec![("x-api-key", padded_bound.as_bytes())],
        ),
        (
            "dpop presentation",
            vec![("authorization", dpop.as_bytes()), ("dpop", &b"a.b.c"[..])],
        ),
        (
            "core-signed on authorization",
            vec![("authorization", &b"Bearer bbk_e30.c2ln"[..])],
        ),
        (
            "core-signed on a carrier",
            vec![("x-api-key", &b"bbd_e30.c2ln"[..])],
        ),
        (
            "core-signed beside a plain bearer",
            vec![
                ("authorization", &b"Bearer bbk_e30.c2ln"[..]),
                ("x-api-key", own.as_bytes()),
            ],
        ),
        (
            "duplicate carriers",
            vec![("x-api-key", own.as_bytes()), ("x-api-key", own.as_bytes())],
        ),
        (
            "a disagreeing owner's token",
            vec![("authorization", disagreeing.as_bytes())],
        ),
        (
            "a carrier longer than a listener head",
            vec![("x-api-key", long_carrier.as_bytes())],
        ),
        ("more carriers than any plugin names", many_carriers.clone()),
    ];
    for (stream, (row, fields)) in (1_u64..).zip(rows) {
        let fields: Vec<(String, Vec<u8>)> = fields
            .iter()
            .map(|(name, value)| ((*name).to_owned(), value.to_vec()))
            .collect();
        let (request, _wire, _cx, _owner) = arrival_with(&f, stream, fields, b"admin-body");
        let snapshot = request.binding().snapshot().expect("a snapshot");
        let before = cells_before(&snapshot, &chain, PLANE_A);
        let after = cells_after(&snapshot, &chain, PLANE_A);
        assert_eq!(after, before, "{row}: every judge reads the head as before");
    }
}

/// The up-front charge (designer condition 2): a request that cannot pay for its kept lines is
/// refused `DataRefused::Capacity` (the reason each view gave; no refusal-table row, so the data
/// route ends the request unanswered, as before) before any judge decodes its token, so it is
/// not a cheaper way to make the engine work.
#[tokio::test(flavor = "current_thread")]
async fn a_request_that_cannot_pay_for_its_lines_is_refused_before_any_decode() {
    crate::issuer::issuer_seam_tests::owner();
    let (f, port) = bound_route();
    let foreign = format!("Bearer {}", minted_for(PLANE_B));
    let fields = vec![("authorization".to_owned(), foreign.into_bytes())];
    let (mut request, _wire, cx, _owner) = arrival_with(&f, 1, fields, b"admin-body");
    // The head's snapshot is taken (and charged) now; then everything the process has left is
    // held, so the kept lines cannot be paid for.
    let snapshot = request.binding().snapshot().expect("a snapshot");
    let preparation = request.begin_data_preparation().unwrap();
    let (total, data) = f.budget.used();
    let left = ((1_usize << 20) - total).min((1 << 20) - (1 << 18) - data);
    let _held = request
        .binding()
        .request()
        .try_reserve(left)
        .expect("hold the rest");
    let before = busbar_contract::work_count::auth_reads_here();
    let judged = f
        .route
        .prepare(preparation, cx)
        .await
        .map(drop)
        .map_err(|failed| failed.reason());
    let after = busbar_contract::work_count::auth_reads_here();
    assert_eq!(judged, Err(DataRefused::Capacity));
    assert_eq!(
        DataRefused::Capacity.refusal(true),
        None,
        "no refusal-table row: the request is ended unanswered, as each view's refusal was"
    );
    assert_eq!(after.1 - before.1, 0, "no token was decoded");
    assert_eq!(port.calls.load(Ordering::SeqCst), 0);
    drop(snapshot);
}

/// The per-line verdict fails closed: a token line the owner's one reading stated no verdict for
/// is refused by the bound-carrier scan, never read as unbound; once the owner is asked, the same
/// unbound line passes. The owner is asked once, so the scan decodes nothing itself.
#[tokio::test(flavor = "current_thread")]
async fn a_token_line_with_no_owner_verdict_is_refused_and_the_scan_decodes_nothing() {
    crate::issuer::issuer_seam_tests::owner();
    let (f, _port) = bound_route();
    let chain = Arc::clone(&f.route.owners.chain);
    let own = bearer_line(&minted_for(PLANE_A));
    let fields = vec![("authorization".to_owned(), own.into_bytes())];
    let (request, _wire, _cx, _owner) = arrival_with(&f, 1, fields, b"admin-body");
    let snapshot = request.binding().snapshot().expect("a snapshot");
    let head = crate::auth::native_keys::HeadCredentials::read(Arc::clone(&snapshot), &chain)
        .expect("the lines are paid for");
    assert_eq!(
        refuse_sender_bound(&head, &chain, None),
        Err(DataRefused::Credential),
        "no verdict stated: refused"
    );
    let asked = busbar_contract::work_count::auth_reads_here();
    assert_eq!(
        head.ask_owner(|name| chain.reads_header(name)),
        crate::issuer::seam::Constraint::Unbound
    );
    let scanned = busbar_contract::work_count::auth_reads_here();
    assert_eq!(refuse_sender_bound(&head, &chain, None), Ok(()));
    let after = busbar_contract::work_count::auth_reads_here();
    assert_eq!(
        scanned.1 - asked.1,
        1,
        "the owner's one reading decodes the token"
    );
    assert_eq!(
        after.1 - scanned.1,
        0,
        "the scan consumes the verdict, decoding nothing"
    );
}

/// A `keys` carrier named as the owner's proof field (`dpop`) is a configuration error: refused
/// where configuration is applied (validate, boot, admin apply all read the carriers through
/// `AuthCfg::key_carriers`) with its published code BUSBAR-3175 naming the carrier, never found as
/// a 401 on every request (CRED-ONCE designer 2A, 2026-11-24).
#[test]
fn a_key_carrier_named_as_the_proof_field_is_refused_at_config() {
    use crate::config::{AuthCfg, AuthChainEntry, KEYS_MODULE};
    crate::issuer::issuer_seam_tests::owner();
    let entry = AuthChainEntry {
        settings: busbar_contract::yaml::from_str("carriers: [authorization, dpop]\n")
            .expect("settings parse"),
        ..AuthChainEntry::bare(KEYS_MODULE)
    };
    let refused = AuthCfg::with_chain(vec![entry])
        .key_carriers()
        .expect_err("the proof field is no key carrier");
    assert!(refused.contains("BUSBAR-3175"), "{refused}");
    assert!(refused.contains("`dpop`"), "{refused}");
}

/// One chain member declaring `carriers` (its D_CARRIER header items, `proof` marking a proof
/// carrier), assembled into a data chain.
fn chain_declaring(carriers: &[(&str, bool)]) -> Result<NativeChain, &'static str> {
    let declared: Box<[busbar_ports::auth::DeclaredCarrier]> = carriers
        .iter()
        .map(|(field, proof)| busbar_ports::auth::DeclaredCarrier {
            place: busbar_ports::auth::CarrierPlace::Header,
            field: Box::from(*field),
            scheme: None,
            proof: *proof,
        })
        .collect();
    let port = Arc::new(CarrierKeys {
        calls: AtomicUsize::new(0),
        carriers: carriers
            .iter()
            .map(|(field, _)| Box::<str>::from(*field))
            .collect(),
        declared,
    });
    let member = Arc::new(AuthInstance {
        opened: OpenedAuth {
            who: Namespace {
                plugin: "verified-image".into(),
                name: "provider-42".into(),
                instance: 42,
                slot: 4,
            },
            port,
            methods: busbar_plugin_abi::auth::M_VERIFY,
            out_of_process: false,
            limits: InstanceLimits::default(),
        },
        keys: Arc::new(KeyRefresh::new(Duration::from_secs(30))),
        holds: Box::default(),
    });
    NativeChain::data(7, vec![member], chain_owners())
}

/// A chain member that declares the owner's proof field as a CREDENTIAL header is refused when
/// the chain is assembled (boot and apply), with BUSBAR-3175: no request ever meets it. The same
/// field declared as the member's PROOF carrier (CF_PROOF, a DPoP-verifying image) is the legal
/// shape and is assembled.
#[test]
fn a_member_declaring_the_proof_field_as_a_credential_is_refused_at_assembly() {
    crate::issuer::issuer_seam_tests::owner();
    let refused = chain_declaring(&[("authorization", false), ("dpop", false)])
        .err()
        .expect("a member reading the proof field as a credential is refused");
    assert!(refused.contains("BUSBAR-3175"), "{refused}");
    assert!(
        chain_declaring(&[("authorization", false), ("dpop", true)]).is_ok(),
        "a proof carrier named as the proof field is the legal shape"
    );
}

/// A route whose member declares the proof field as its proof carrier reads that line, so the
/// owner's one reading states its verdict too: a request presenting an unbound bearer beside a
/// DPoP proof header is judged as before (the bound-carrier scan finds every line it reads
/// answered), never refused for a line the owner left unanswered.
#[tokio::test(flavor = "current_thread")]
async fn a_proof_carrier_line_gets_its_verdict_and_is_judged_as_before() {
    crate::issuer::issuer_seam_tests::owner();
    let chain = chain_declaring(&[("authorization", false), ("dpop", true)]).expect("legal");
    let (f, _port) = bound_route();
    let own = bearer_line(&minted_for(PLANE_A));
    let fields = vec![
        ("authorization".to_owned(), own.into_bytes()),
        ("dpop".to_owned(), b"a.b.c".to_vec()),
    ];
    let (request, _wire, _cx, _owner) = arrival_with(&f, 1, fields, b"admin-body");
    let snapshot = request.binding().snapshot().expect("a snapshot");
    let head = crate::auth::native_keys::HeadCredentials::read(Arc::clone(&snapshot), &chain)
        .expect("the lines are paid for");
    assert_eq!(
        head.ask_owner(|name| chain.reads_header(name)),
        crate::issuer::seam::Constraint::Unbound
    );
    assert_eq!(refuse_sender_bound(&head, &chain, None), Ok(()));
}
