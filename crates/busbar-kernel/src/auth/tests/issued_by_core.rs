// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! OAUTH-CORE section 3 (OAC-3): a credential core's issuer issued is judged by core alone, through
//! the chain's built-in member `keys`, and is never handed to a plugin instance. The issuer answers
//! for it (live, dead, or unable to answer); its audience must be the route's exactly; its scopes
//! are the roles it asserts under the reserved provider name `issuer`, mapped through
//! `auth.role_bindings.issuer` like any provider's. The 401 of a route whose chain admits one is
//! core's to write: no plugin instance is involved in a core-issued credential, so none states its
//! challenge, and the route's plane needs to state none.

use super::*;
use crate::auth::native_chain::BuiltIn;
use crate::auth::native_keys::route_challenge;
use base64::Engine as _;

const PUBLIC_URL: &str = "https://gw.example.com";
/// The audience every grant of the kernel's test issuer names
/// (`issuer::issuer_seam_tests::issued`).
const AUDIENCE: &str = crate::issuer::issuer_seam_tests::URL;
/// Another resource of the same deployment.
const OTHER: &str = "https://gw.example.com/resource/b";
/// The reserved provider name a core-issued credential's scopes are bound under (DESIGN-REFINE
/// R22: `auth.role_bindings.issuer.<scope>`).
const RESERVED: &str = "issuer";
const PLANE: &str =
    "Bearer resource_metadata=\"https://gw.example.com/.well-known/plane-stated/resource\"";

/// What the kernel's test issuer renders for [`AUDIENCE`]
/// (`issuer::issuer_seam_tests::owner_challenge`).
fn cores() -> Option<Box<str>> {
    crate::issuer::issuer_seam_tests::owner_challenge(AUDIENCE).map(String::into_boxed_str)
}

fn plane() -> Option<Box<str>> {
    Some(Box::from(PLANE))
}

/// A token shaped as the issuer issues it: a JWS whose payload names `aud` (so the head's audience
/// pre-filter reads it as bound there), and whose last segment tells the test issuer what it holds
/// (`issued-live`, `issued-dead`, `issued-unavailable`).
fn issued_token(aud: &str, held: &str) -> String {
    let b64 = |v: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(v);
    format!(
        "{}.{}.{held}",
        b64(br#"{"alg":"ES256","typ":"at+jwt"}"#),
        b64(format!(r#"{{"iss":"{PUBLIC_URL}","sub":"user-1","aud":"{aud}"}}"#).as_bytes())
    )
}

/// The fixture's selecting route on a deployment that is its own issuer, judged by a chain of an
/// instance that verifies (and counts) whatever it is handed, with the built-in member `keys` when
/// `keys`. `audience`: the resource the route is bound to. `bound_read`: the issued scope `read` is
/// bound under the reserved name to the pool the route selects.
fn issued_route(keys: bool, audience: Option<&str>, bound_read: bool) -> Fixture {
    crate::test_hooks::member_sets::declare_grant("pools", &["pool"]);
    let issuer = crate::issuer::issuer_seam_tests::owner();
    let mut f = fixture_editing(true, true, Vec::new(), false, |app| {
        app.public_url = Some(PUBLIC_URL.into());
        app.issuer = Some(issuer);
        if bound_read {
            app.role_bindings_mut().insert(
                RESERVED.into(),
                BTreeMap::from([(
                    "read".into(),
                    crate::config::RoleBindingCfg {
                        group: Some("g".into()),
                        admin_scope: None,
                        verbs: None,
                        plane_grants: BTreeMap::from([(
                            "allowed_pools".into(),
                            vec!["chat".into()],
                        )]),
                        allow_caller_credential: Vec::new(),
                    },
                )]),
            );
        }
    });
    let chain = Arc::new(
        NativeChain::data_with(
            7,
            vec![instance(42, f.calls.clone())],
            chain_owners(),
            BuiltIn {
                anonymous: false,
                keys,
            },
        )
        .unwrap(),
    );
    let route = Arc::get_mut(&mut f.route).unwrap();
    route.withheld = withheld_carriers(&chain);
    route.owners.chain = chain;
    route.audience = audience.map(Arc::from);
    route.public_url = Some(Arc::from(PUBLIC_URL));
    f
}

/// The route's preparation of one request presenting `token` as its bearer, and the stream that
/// carries it (held for as long as the request is completed).
async fn presented_on(
    f: &Fixture,
    stream: u64,
    token: &str,
) -> (Result<PreparedPhysicalFixture, DataRefused>, StreamOwner) {
    let (request, selected, cx, owner) = arrival_with_fields(
        f,
        stream,
        vec![(
            "authorization".to_owned(),
            format!("Bearer {token}").into_bytes(),
        )],
    );
    (f.route.prepare_test(request, selected, cx).await, owner)
}

/// [`presented_on`] for a request that is not completed.
async fn presented(f: &Fixture, stream: u64, token: &str) -> Result<(), DataRefused> {
    presented_on(f, stream, token).await.0.map(drop)
}

fn verified(f: &Fixture) -> usize {
    f.calls.calls.load(Ordering::SeqCst)
}

/// Chain `[keys, instance]`: a live token core's issuer granted for the route's audience is admitted
/// by core, as the subject the issuer names, under the reserved provider name. The instance is
/// never handed it, and its scope `read` earns what `role_bindings.issuer.read` grants.
#[tokio::test]
async fn issued_token_is_never_handed_to_a_chain_instance() {
    let f = issued_route(true, Some(AUDIENCE), true);
    let (prepared, _owner) = presented_on(&f, 1, &issued_token(AUDIENCE, "issued-live")).await;
    let prepared = prepared.expect("a live issued token for this resource is admitted");
    assert_eq!(verified(&f), 0, "no chain instance is handed it");
    assert_eq!(prepared.pending.prepared.provider(), RESERVED);
    assert_eq!(prepared.pending.prepared.identity().subject(), "user-1");
    prepared
        .complete()
        .await
        .expect("its scope `read` is bound to the pool the route selects");
    assert_eq!(verified(&f), 0, "no chain instance is handed it");
}

/// A scope no `role_bindings.issuer` entry binds confers nothing: the caller is verified (core
/// judged its token) and holds no grant, so the request is refused at Approve (403), never handed to
/// an instance that would grant it something else.
#[tokio::test]
async fn scopeless_token_holds_no_grant() {
    let f = issued_route(true, Some(AUDIENCE), false);
    let (prepared, _owner) = presented_on(&f, 1, &issued_token(AUDIENCE, "issued-live")).await;
    let prepared = prepared.expect("the token is live: the caller is verified");
    assert_eq!(prepared.pending.prepared.provider(), RESERVED);
    assert!(matches!(prepared.complete().await, Err(DataRefused::Scope)));
    assert_eq!(verified(&f), 0, "no chain instance is handed it");
}

/// The issuer's grant names one audience; it is admitted only on a route bound to exactly that one.
/// A route bound to another resource, or to none, refuses it with the one 401, and no instance is
/// handed it in either case.
#[tokio::test]
async fn foreign_audience_refused() {
    // The token's own `aud` passes the head's pre-filter; the issuer's grant names another resource.
    let f = issued_route(true, Some(OTHER), true);
    assert!(matches!(
        presented(&f, 1, &issued_token(OTHER, "issued-live")).await,
        Err(DataRefused::Credential)
    ));
    assert_eq!(verified(&f), 0);

    let f = issued_route(true, None, true);
    assert!(matches!(
        presented(&f, 1, &issued_token(AUDIENCE, "issued-live")).await,
        Err(DataRefused::Credential)
    ));
    assert_eq!(verified(&f), 0, "a route bound to none never hands it on");
}

/// Dead (revoked, expired, never held) is the one 401; an issuer that cannot answer is 503. Bound
/// or not, the route never hands the token to an instance instead.
#[tokio::test]
async fn revoked_is_refused_and_unavailable_is_503() {
    for audience in [Some(AUDIENCE), None] {
        let f = issued_route(true, audience, true);
        assert!(
            matches!(
                presented(&f, 1, &issued_token(AUDIENCE, "issued-dead")).await,
                Err(DataRefused::Credential)
            ),
            "{audience:?}"
        );
        let unavailable = presented(&f, 2, &issued_token(AUDIENCE, "issued-unavailable")).await;
        assert!(
            matches!(unavailable, Err(DataRefused::Unavailable)),
            "{audience:?}"
        );
        assert_eq!(
            DataRefused::Unavailable
                .refusal(true)
                .expect("answered")
                .row(false)
                .status,
            503
        );
        assert_eq!(verified(&f), 0, "{audience:?}: no instance is handed it");
    }
}

/// Only `keys` admits a core-issued credential. A chain that does not name it (the admin chain
/// never does) refuses one with the one 401 and hands it to none of its instances.
#[tokio::test]
async fn admin_chain_never_admits_an_issued_token() {
    let f = issued_route(false, Some(AUDIENCE), true);
    assert!(matches!(
        presented(&f, 1, &issued_token(AUDIENCE, "issued-live")).await,
        Err(DataRefused::Credential)
    ));
    assert_eq!(verified(&f), 0, "no chain instance is handed it");
    let admin = NativeChain::operator(
        Vec::new(),
        crate::auth::native_policy::ChainPolicy::new(7, Vec::new()),
        chain_owners(),
    );
    assert!(!admin.admits_keys(), "the admin chain never names `keys`");
}

/// A route whose chain names `keys` and states no challenge of its own, bound to an audience on a
/// deployment with a public URL, is answered with core's challenge for that audience: whether its
/// plane states one or not, and in place of the plane's.
#[test]
fn a_keys_route_bound_to_an_audience_is_challenged_by_core() {
    crate::issuer::issuer_seam_tests::owner();
    let core = cores();
    assert!(core.is_some(), "the test issuer renders a challenge");
    assert_eq!(
        route_challenge(
            None,
            true,
            Some(PUBLIC_URL),
            Some(PUBLIC_URL),
            Some(AUDIENCE),
            None
        ),
        core,
        "a [keys] chain on a plane that states no challenge: core writes it"
    );
    assert_eq!(
        route_challenge(
            None,
            true,
            Some(PUBLIC_URL),
            Some(PUBLIC_URL),
            Some(AUDIENCE),
            plane()
        ),
        core,
        "core's challenge, not the plane's, answers for a credential core issued"
    );
}

/// Core writes its challenge only where a credential it issued can be admitted: the chain names
/// `keys`, the route is bound to an audience (every credential core issues names one), and the
/// deployment has a public URL (its identity). Elsewhere the route keeps the plane's challenge, or
/// core's generic one. A chain instance that states a challenge answers with its own.
#[test]
fn core_challenges_only_where_its_credential_is_admitted() {
    crate::issuer::issuer_seam_tests::owner();
    let at = |instance: Option<&'static str>,
              keys: bool,
              public_url: Option<&'static str>,
              audience: Option<&'static str>,
              plane: Option<Box<str>>| {
        route_challenge(instance, keys, public_url, public_url, audience, plane)
    };
    let url = Some(PUBLIC_URL);
    let aud = Some(AUDIENCE);
    assert_eq!(at(None, false, url, aud, plane()), plane(), "no `keys`");
    assert_eq!(at(None, false, url, aud, None), None, "no `keys`, no plane");
    assert_eq!(at(None, true, url, None, plane()), plane(), "no audience");
    assert_eq!(
        at(None, true, url, None, None),
        None,
        "no audience, no plane"
    );
    assert_eq!(at(None, true, None, aud, None), None, "no public URL");
    assert_eq!(
        at(Some("Bearer realm=\"instance\""), true, url, aud, plane()).as_deref(),
        Some("Bearer realm=\"instance\""),
        "an instance's own challenge answers first"
    );
}

/// ADMIT-SNAPSHOT binding 1: a refusal reason never comes from a discarded admission pass. The
/// scopeless token's pass refuses Scope; a publication overlaps that pass (forced:
/// `state::OVERLAP_NEXT_ADMISSION`), so the pass is discarded and the request, holding the replaced
/// generation, is refused stale: it answers the stale reason (Policy), never the discarded Scope.
#[tokio::test]
async fn an_overlapped_admission_answers_the_stale_reason_not_the_discarded_pass() {
    let f = issued_route(true, Some(AUDIENCE), false);
    let (prepared, _owner) = presented_on(&f, 1, &issued_token(AUDIENCE, "issued-live")).await;
    let prepared = prepared.expect("the token is live: the caller is verified");
    crate::state::OVERLAP_NEXT_ADMISSION.with(|armed| armed.set(true));
    let answered = prepared.complete().await;
    assert!(
        matches!(answered, Err(DataRefused::Policy)),
        "an overlapped admission answered {:?}",
        answered.as_ref().err()
    );
    assert!(
        !crate::state::OVERLAP_NEXT_ADMISSION.with(std::cell::Cell::get),
        "the admission was overlapped"
    );
}
